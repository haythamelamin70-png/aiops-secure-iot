"""Bounded, read-only evidence collection and numeric memory for a warehouse investigation.

The code, not the language model, selects the queries and records their results.
No device commands, credentials, raw device messages or free-form model text are used.
"""
from __future__ import annotations

import json
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import AgentRun, Alert, ApprovalRequest, AuthEvent, Device, SensorReading, utcnow

WINDOW_MINUTES = 60
MAX_REFERENCES = 10
METRICS = ("devices", "unhealthy_devices", "trusted_readings", "trusted_anomalies",
           "untrusted_readings", "auth_failures", "critical_alerts", "warning_alerts", "pending_approvals")
RISK_RANK = {"unknown": -1, "low": 0, "medium": 1, "high": 2, "critical": 3}


def _count(db: Session, model, *conditions) -> int:
    return db.scalar(select(func.count()).select_from(model).where(*conditions)) or 0


def _refs(db: Session, model, *conditions) -> list[int]:
    return list(db.scalars(select(model.id).where(*conditions).order_by(model.id.desc()).limit(MAX_REFERENCES)))


def _memory(db: Session, current: dict, run_id: int) -> dict:
    # Only validated integer counters from earlier server-generated snapshots. Never recycle
    # agent-generated prose, tool output, instructions, secrets or arbitrary historical JSON.
    rows = db.execute(select(AgentRun.id, AgentRun.report).where(
        AgentRun.id < run_id, AgentRun.status == "completed").order_by(AgentRun.id.desc()).limit(10))
    for prev_id, raw in rows:
        try:
            prev = json.loads(raw)["investigation"]
            facts = prev["metrics"]
            if prev["version"] != 1 or prev["window_minutes"] != WINDOW_MINUTES:
                continue
            if not all(type(facts[k]) is int and facts[k] >= 0 for k in METRICS):
                continue
        except (KeyError, TypeError, ValueError):
            continue
        return {"previous_run_id": prev_id, "delta": {k: current[k] - facts[k] for k in METRICS}}
    return {"previous_run_id": None, "delta": {}}


def collect(db: Session, run_id: int) -> dict:
    now = utcnow()
    cutoff = now - timedelta(minutes=WINDOW_MINUTES)
    # Count by server receipt time rather than the untrusted sensor clock.
    recent = (SensorReading.received_at >= cutoff, SensorReading.received_at <= now)
    trusted = (*recent, SensorReading.trusted.is_(True))
    anomalies = (*trusted, SensorReading.anomaly_flag.is_(True))
    failures = (AuthEvent.timestamp >= cutoff, AuthEvent.timestamp <= now, AuthEvent.success.is_(False))
    # Only rule-engine/auth-gateway facts count as independently observed alerts, not model prose.
    actionable = (Alert.status.in_(("open", "acknowledged")), Alert.source.in_(("rule-engine", "auth-gateway")))
    critical = (*actionable, Alert.severity == "critical")
    warning = (*actionable, Alert.severity == "warning")
    unhealthy = (Device.status.in_(("offline", "degraded", "quarantined")),)
    pending = (ApprovalRequest.status == "pending",)
    facts = {
        "devices": _count(db, Device),
        "unhealthy_devices": _count(db, Device, *unhealthy),
        "trusted_readings": _count(db, SensorReading, *trusted),
        "trusted_anomalies": _count(db, SensorReading, *anomalies),
        "untrusted_readings": _count(db, SensorReading, *recent, SensorReading.trusted.is_(False)),
        "auth_failures": _count(db, AuthEvent, *failures),
        "critical_alerts": _count(db, Alert, *critical),
        "warning_alerts": _count(db, Alert, *warning),
        "pending_approvals": _count(db, ApprovalRequest, *pending),
    }
    risk = ("critical" if facts["critical_alerts"] else
            "high" if facts["auth_failures"] or facts["untrusted_readings"] else
            "medium" if facts["warning_alerts"] or facts["unhealthy_devices"] or facts["trusted_anomalies"] else
            "low" if facts["trusted_readings"] else "unknown")
    return {
        "version": 1,
        "captured_at": now.isoformat() + "Z",
        "window_minutes": WINDOW_MINUTES,
        "plan": ["Collect fleet health", "Check trusted telemetry", "Check authentication and rule alerts",
                 "Review pending approvals", "Compare with previous run", "Review agent report against evidence"],
        "metrics": facts,
        "references": {
            "sensor_readings": _refs(db, SensorReading, *anomalies),
            "auth_events": _refs(db, AuthEvent, *failures),
            "alerts": _refs(db, Alert, *critical),
            "approval_requests": _refs(db, ApprovalRequest, *pending),
        },
        "memory": _memory(db, facts, run_id),
        "evidence_risk": risk,
        "coverage": "trusted_telemetry_present" if facts["trusted_readings"] else "no_recent_trusted_telemetry",
        "limitations": ["Counts are database observations, not proof of root cause.",
                        "Readings and authentication failures cover the last 60 minutes; alerts and approvals are current state.",
                        "References are the latest 10 matching row IDs per category, not the complete evidence set.",
                        "Window counts may overlap previous runs; changes are not independent events."],
    }


def review(trace: dict, report: dict) -> dict:
    risk = report.get("risk_level")
    evidence = trace["evidence_risk"]
    valid_risk = isinstance(risk, str) and risk in RISK_RANK
    state = ("report_unavailable" if not valid_risk else
             "insufficient_telemetry" if evidence == "unknown" else
             "human_review_required" if RISK_RANK[risk] < RISK_RANK[evidence] else "not_below_evidence")
    # An empty telemetry window cannot establish low risk, even if the model says low.
    effective = (max((risk, evidence), key=RISK_RANK.get) if valid_risk else evidence)
    if evidence == "unknown" and effective == "low":
        effective = "unknown"
    # The original model report remains visible; the independent floor is separately labelled.
    return {**trace, "review": state, "agent_risk": risk,
            "actions_are_advisory": True,
            "effective_risk": effective}
