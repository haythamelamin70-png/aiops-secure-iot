"""Bounded retrieval, durable evidence memory, planning and independent evaluation.

No model-generated code, unrestricted tools, raw historical prompts or autonomous
configuration changes. Reference knowledge is curated in source control.
"""
from __future__ import annotations

import json
import re
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import iot_discovery
from ..models import AgentRun, LearningDecision, OperatorNote, utcnow

CARDS = (
    {"id": "K01", "domain": "all", "topic": "sensor evidence",
     "text": "Compare recent trusted readings from independent sensors. Missing or inconsistent telemetry is unknown, not proof of normal operation."},
    {"id": "K02", "domain": "warehouse", "topic": "cold room temperature humidity hvac",
     "text": "Compare cold-chain probes in the same zone and check the configured operating envelope. Escalate a confirmed excursion for human investigation."},
    {"id": "K03", "domain": "manufacturing", "topic": "motor vibration bearing maintenance",
     "text": "Compare vibration and load trends with the equipment's normal baseline. A rising trend warrants inspection by authorised maintenance staff, not a diagnosis by itself."},
    {"id": "K04", "domain": "data_center", "topic": "power supply voltage temperature cooling",
     "text": "Review power and environmental trends together and correlate equipment alarms. Follow the site's approved response procedure; equipment isolation requires authorised personnel."},
    {"id": "K05", "domain": "all", "topic": "security authentication rogue firmware replay signature",
     "text": "Repeated failed authentication or unknown devices require security review. Preserve evidence and request human approval before containment; never disclose keys."},
    {"id": "K06", "domain": "all", "topic": "battery power health connectivity",
     "text": "Review battery, voltage and reporting history together. Arrange inspection if degradation persists. Absence of data is not evidence of a healthy device."},
    {"id": "K08", "domain": "all", "topic": "iot discovery mdns ssdp gateway unknown advertisements",
     "text": "Passive local advertisements are unverified service hints. Compare them with authorised inventory. Do not infer an attack, identity, or trust from an advertisement alone."},
    {"id": "K07", "domain": "all", "topic": "feedback uncertain report explainability",
     "text": "Separate observed facts from hypotheses; include evidence, unknowns and human verification. Treat feedback as observations until a person explicitly reviews it."},
)
DOMAINS = ("warehouse", "manufacturing", "data_center")
FOCUS = {
    "evidence": "Prioritise cross-device evidence and explicitly distinguish facts from hypotheses.",
    "security": "Prioritise authentication evidence and human containment review.",
    "maintenance": "Prioritise condition trends and proportionate inspection recommendations.",
    "uncertainty": "Highlight missing readings, uncertainty and verification needs.",
}
METRICS = ("devices", "unhealthy_devices", "trusted_readings", "trusted_anomalies",
           "untrusted_readings", "auth_failures", "critical_alerts", "warning_alerts", "pending_approvals")


def retrieve(query: str, domain: str = "warehouse", limit: int = 3) -> list[dict]:
    """Small offline lexical RAG. Knowledge is fixed reference context, never command authority."""
    if domain not in DOMAINS:
        raise ValueError("Unknown domain")
    tokens = set(re.findall(r"[a-z0-9]+", query.lower()[:1000]))
    candidates = []
    for card in CARDS:
        if card["domain"] not in (domain, "all"):
            continue
        overlap = len(tokens.intersection(re.findall(r"[a-z0-9]+", (card["topic"] + " " + card["text"]).lower())))
        if overlap:
            candidates.append((overlap, card))
    candidates.sort(key=lambda x: (-x[0], x[1]["id"]))
    return [dict(c) for _, c in candidates[:max(1, min(5, limit))]]


def memory(db: Session, before_id: int | None = None) -> dict:
    """Persisted run evidence, not raw report prose; last 30 days / at most 30 runs."""
    q = select(AgentRun.id, AgentRun.started_at, AgentRun.report).where(
        AgentRun.status == "completed", AgentRun.started_at >= utcnow() - timedelta(days=30))
    if before_id is not None:
        q = q.where(AgentRun.id < before_id)
    samples = []
    for rid, started, raw in db.execute(q.order_by(AgentRun.id.desc()).limit(30)):
        try:
            v = json.loads(raw)["investigation"]
            m = v["metrics"]
            if v["version"] != 1 or v["window_minutes"] != 60 or any(
                    type(m.get(k)) is not int or m[k] < 0 for k in METRICS):
                continue
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        samples.append({"run_id": rid, "time": started.isoformat() + "Z",
                        "metrics": {k: m[k] for k in METRICS}})
    delta = ({k: samples[0]["metrics"][k] - samples[-1]["metrics"][k] for k in METRICS}
             if len(samples) > 1 else {})
    return {"samples": samples, "delta": delta, "window_days": 30,
            "limitation": "Overlapping observations, not independent incidents."}


def learning(db: Session) -> dict:
    # Only reviewed, enumerated focus choices influence future plans. Never send raw notes to AI.
    row = db.scalar(select(LearningDecision).order_by(LearningDecision.id.desc()).limit(1))
    counts = dict(db.execute(select(OperatorNote.rating, func.count()).where(
        OperatorNote.kind == "feedback").group_by(OperatorNote.rating)).all())
    return {"focus": row.focus if row else None, "instruction": FOCUS.get(row.focus, "") if row else "",
            "decision_id": row.id if row else None, "helpful": counts.get("helpful", 0),
            "not_helpful": counts.get("not_helpful", 0)}


def adaptive_plan(metrics: dict, focus: str | None = None) -> list[dict]:
    """Advisory steps, prioritised by independently observed counts (no device commands)."""
    plan = [{"task": "Verify current trusted readings and data coverage", "owner": "Device Health", "priority": "high"}]
    if metrics.get("critical_alerts", 0) or metrics.get("trusted_anomalies", 0):
        plan.append({"task": "Correlate critical alerts and anomalous readings", "owner": "Anomaly Detection", "priority": "urgent"})
    if metrics.get("auth_failures", 0) or metrics.get("untrusted_readings", 0):
        plan.append({"task": "Review failed authentication and untrusted evidence", "owner": "Cybersecurity", "priority": "urgent"})
    if metrics.get("unhealthy_devices", 0):
        plan.append({"task": "Review equipment condition and inspection needs", "owner": "Maintenance", "priority": "high"})
    if not metrics.get("trusted_readings", 0):
        plan.append({"task": "Flag missing telemetry; do not infer normal operation", "owner": "Device Health", "priority": "urgent"})
    if focus in FOCUS:
        plan.append({"task": FOCUS[focus], "owner": "Incident Commander", "priority": "high"})
    if metrics.get("pending_approvals", 0):
        plan.append({"task": "Refer pending requests to authorised human reviewer", "owner": "Incident Commander", "priority": "urgent"})
    plan.append({"task": "Compare prior evidence and review final report", "owner": "Incident Commander", "priority": "normal"})
    return sorted(plan, key=lambda s: {"urgent": 0, "high": 1, "normal": 2}[s["priority"]])


def enrich(db: Session, trace: dict, run_id: int) -> dict:
    m = trace["metrics"]
    remembered = memory(db, run_id)
    learned = learning(db)
    query = "sensor evidence maintenance battery"
    if m["auth_failures"] or m["untrusted_readings"]:
        query += " security authentication rogue"
    if m["critical_alerts"] or m["trusted_anomalies"]:
        query += " temperature cold room vibration"
    discovered = iot_discovery.summary(db)
    plan = adaptive_plan(m, learned["focus"])
    if discovered["pending_review_1h"]:
        query += " iot discovery gateway advertisements"
        plan.append({"task": "Review unverified LAN advertisements against authorised inventory", "owner": "Cybersecurity", "priority": "high"})
    return {"version": 1, "knowledge": retrieve(query), "history": remembered,
            "supervised_focus": learned, "adaptive_plan": plan, "iot_detection": discovered}


def evaluate(trace: dict, report: dict) -> dict:
    """Check observable criteria, not an assertion that the report is factually correct."""
    ev = trace["intelligence"]
    risk_review = trace.get("review")
    checks = {
        "report_available": bool(report.get("summary")) and report.get("risk_level") in ("low", "medium", "high", "critical"),
        "risk_not_below_evidence": risk_review == "not_below_evidence",
        "trusted_telemetry_present": trace.get("coverage") == "trusted_telemetry_present",
        "reference_context_available": bool(ev["knowledge"]),
    }
    return {"checks": checks, "passed": sum(checks.values()), "total": len(checks),
            "status": "review_ready" if all(checks.values()) else "human_review_needed",
            "limitations": "Checks are evidence-coverage and report-format checks; they do not certify causal accuracy.",
            "advisory_only": True}
