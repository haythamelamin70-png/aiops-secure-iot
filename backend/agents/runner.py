"""Chooses CrewAI or the rule-based crew, runs it and stores the result in agent_runs."""
from __future__ import annotations

import json
import logging
import threading
import traceback

from sqlalchemy import select

from .. import config
from ..database import session_scope
from ..models import AgentRun, ApprovalRequest, utcnow
from . import guardrails
from .crew import crewai_available, run_crewai
from .rule_agents import run_rule_crew

log = logging.getLogger("aiops.agents")
_lock = threading.Lock()


def _validated(report: dict) -> dict:
    """Apply the output guardrail to any report (rule-based reports are validated too)."""
    extra = {k: v for k, v in report.items() if k in ("note", "specialist_outputs")}
    clean, err = guardrails.validate_report(report)
    if clean is None:
        raise ValueError(f"Agent report failed the output guardrail: {err}")
    return guardrails.ground_report({**clean, **extra})


def _waiting_for_approval() -> list[str]:
    """Taken from the database, not from the model, so the report cannot claim a pending action is done."""
    with session_scope() as db:
        return [f"{r.action.capitalize()} {r.device_id}" for r in db.scalars(select(ApprovalRequest).where(
            ApprovalRequest.status == "pending").order_by(ApprovalRequest.id).limit(20))]


def resolve_mode() -> tuple[str, str]:
    if config.AGENT_MODE == "rules":
        return "rules", "AGENT_MODE=rules"
    ok, why = crewai_available()
    if ok:
        return "crewai", f"CrewAI with {config.CREW_LLM_MODEL}"
    if config.AGENT_MODE == "crewai":
        return "crewai", why  # will fail loudly and be recorded
    return "rules", f"rule-based fallback ({why})"


def close_interrupted_runs() -> int:
    """Called at startup: a run still marked "running" was cut off by a restart."""
    with session_scope() as db:
        runs = db.scalars(select(AgentRun).where(AgentRun.status == "running")).all()
        for run in runs:
            run.status, run.finished_at = "failed", utcnow()
            run.error = "Interrupted by a backend restart."
        return len(runs)


def run_agents(trigger: str = "manual") -> int | None:
    """Run one agent cycle. Returns the AgentRun id, or None if a run is already in progress."""
    run = claim_run(trigger)
    if run is None:
        return None
    finish_run(*run)
    return run[0]


def claim_run(trigger: str) -> tuple[int, str] | None:
    """Reserve the single agent slot and commit the running record before returning its ID."""
    if not _lock.acquire(blocking=False):
        return None
    try:
        mode, why = resolve_mode()
        with session_scope() as db:
            run = AgentRun(mode=mode, trigger=trigger, status="running", summary=why)
            db.add(run)
            db.flush()
            run_id = run.id
        return run_id, mode
    except BaseException:
        _lock.release()
        raise


def finish_run(run_id: int, mode: str) -> None:
    """Execute a claimed run and release its slot once the report has been stored."""
    try:
        guardrails.start_run()
        events: list[dict] = []
        try:
            report = _validated(run_crewai() if mode == "crewai" else run_rule_crew())
            status, error = "completed", ""
        except Exception as exc:
            log.exception("Agent run failed")
            report, status, error = {}, "failed", f"{exc}\n{traceback.format_exc(limit=3)}"
            if mode == "crewai" and config.AGENT_MODE == "auto":
                # degrade gracefully: still produce a report with the rule-based crew,
                # with a fresh action budget
                events = guardrails.end_run()
                guardrails.start_run()
                try:
                    report = _validated(run_rule_crew())
                    report["note"] = "CrewAI run failed; rule-based fallback report shown."
                    status, mode = "completed", "rules"
                except Exception as fallback_exc:  # record it instead of leaving the run "running"
                    log.exception("Rule-based fallback failed")
                    error += f"\nFallback also failed: {fallback_exc}"
        finally:
            events += guardrails.end_run()
        report["guardrail_events"] = events
        report["waiting_for_approval"] = _waiting_for_approval()
        with session_scope() as db:
            run = db.get(AgentRun, run_id)
            run.finished_at = utcnow()
            run.status = status
            run.mode = mode
            run.error = error
            run.risk_level = str(report.get("risk_level", ""))
            run.summary = str(report.get("summary", run.summary))
            run.report = json.dumps(report, default=str)
    finally:
        _lock.release()
