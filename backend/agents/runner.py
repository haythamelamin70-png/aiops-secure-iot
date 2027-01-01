"""Chooses CrewAI or the rule-based crew, runs it and stores the result in agent_runs."""
from __future__ import annotations

import json
import logging
import threading
import traceback
from datetime import timedelta

from sqlalchemy import func, select

from .. import config
from ..database import session_scope
from ..models import AgentModelAttempt, AgentRun, ApprovalRequest, utcnow
from . import guardrails, investigation, intelligence
from .crew import crewai_available, run_crewai
from .rule_agents import run_rule_crew

log = logging.getLogger("aiops.agents")
_lock = threading.Lock()


def _validated(report: dict) -> dict:
    """Apply the output guardrail to any report (rule-based reports are validated too)."""
    extra = {}
    if "note" in report:
        extra["note"] = guardrails.clean_text(report["note"], 2000)
    if isinstance(report.get("specialist_outputs"), list):
        extra["specialist_outputs"] = [guardrails.clean_text(v, 12000) for v in report["specialist_outputs"][:4]]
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
    if not _lock.acquire(blocking=False):
        return None
    try:
        mode, why = resolve_mode()
        with session_scope() as db:
            requested_mode = mode
            used = db.scalar(select(func.count()).select_from(AgentModelAttempt).where(
                AgentModelAttempt.started_at >= utcnow() - timedelta(hours=24))) or 0
            limit = config.AGENT_DAILY_CREW_RUN_LIMIT
            budget_blocked = mode == "crewai" and used >= limit
            if budget_blocked:
                mode, why = "rules", "Daily model-run limit reached; rule-based monitoring continues."
            run = AgentRun(mode=mode, trigger=trigger, status="running", summary=why)
            db.add(run)
            db.flush()
            run_id = run.id
            trace = investigation.collect(db, run_id)
            trace['intelligence'] = intelligence.enrich(db, trace, run_id)
            if mode == "crewai":
                db.add(AgentModelAttempt(run_id=run_id))
                used += 1
            trace["model_budget"] = {"requested_mode": requested_mode, "attempts_24h": used,
                                     "limit_24h": limit, "blocked": budget_blocked}
        guardrails.start_run()
        if budget_blocked:
            guardrails.reject("model_budget", "Daily model-run limit reached; rule-based monitoring continues.")
        events: list[dict] = []
        try:
            report = _validated(run_crewai(trace) if mode == "crewai" else run_rule_crew())
            status, error = "completed", ""
        except Exception as exc:
            log.error("Agent run failed (%s)", type(exc).__name__)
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
                    log.error("Rule-based fallback failed (%s)", type(fallback_exc).__name__)
                    error += f"\nFallback also failed: {fallback_exc}"
        finally:
            events += guardrails.end_run()
        if budget_blocked:
            report["note"] = why
        report["investigation"] = investigation.review(trace, report)
        report["intelligence"] = {**trace["intelligence"], "evaluation": intelligence.evaluate(report["investigation"], report)}
        report["investigation"].pop("intelligence", None)
        report["guardrail_events"] = events
        report["waiting_for_approval"] = _waiting_for_approval()
        with session_scope() as db:
            run = db.get(AgentRun, run_id)
            run.finished_at = utcnow()
            run.status = status
            run.mode = mode
            run.error = guardrails.mask_secrets(error)
            run.risk_level = str(report.get("risk_level", ""))
            run.summary = str(report.get("summary", run.summary))
            run.report = json.dumps(report, default=str)
        return run_id
    finally:
        _lock.release()
