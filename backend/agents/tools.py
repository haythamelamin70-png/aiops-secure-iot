"""Plain-Python agent tools. Each opens its own DB session and returns JSON text,
so the same functions back both the CrewAI tools and the rule-based agents."""
from __future__ import annotations

import json

from sqlalchemy import select

from .. import approvals, config, detection
from ..database import session_scope
from ..models import Device
from . import guardrails as G

VALID_SEVERITY = {"info", "warning", "critical"}
VALID_CATEGORY = {"environmental", "equipment", "power", "security", "firmware", "connectivity", "anomaly"}
VALID_PRIORITY = {"low", "medium", "high", "urgent"}


def _window(minutes) -> int:
    """Time window chosen by a model: keep it between one minute and one day."""
    return max(1, min(int(minutes), 1440))


def _dump(obj) -> str:
    return json.dumps(obj, default=str, indent=1)


def get_fleet_overview() -> str:
    with session_scope() as db:
        return _dump(detection.fleet_overview(db))


def get_device_report(device_id: str) -> str:
    with session_scope() as db:
        return _dump(detection.device_report(db, device_id.strip()))


def get_anomaly_scan(minutes: int = 30) -> str:
    with session_scope() as db:
        return _dump(detection.anomaly_scan(db, _window(minutes)))


def get_security_report(minutes: int = 60) -> str:
    with session_scope() as db:
        return _dump(detection.security_report(db, _window(minutes)))


def get_firmware_compliance() -> str:
    with session_scope() as db:
        return _dump(detection.firmware_compliance(db))


def get_maintenance_forecast() -> str:
    with session_scope() as db:
        return _dump(detection.maintenance_forecast(db))


def create_alert(device_id: str, severity: str, category: str, title: str, message: str,
                 recommended_action: str = "", source: str = "crewai-agent") -> str:
    severity, category = str(severity).lower().strip(), str(category).lower().strip()
    if severity not in VALID_SEVERITY or category not in VALID_CATEGORY:
        return G.reject("alerts", f"severity must be {sorted(VALID_SEVERITY)} and category {sorted(VALID_CATEGORY)}")
    title, message = G.clean_text(title, 160), G.clean_text(message, 1000)
    if len(title) < 3:
        return G.reject("alerts", "alert title is empty")
    did = G.clean_text(device_id, 64) or None
    if did and did.upper() in ("FLEET", "ALL", "NONE"):
        did = None
    if did:
        with session_scope() as db:
            if not db.scalar(select(Device.id).where(Device.device_id == did)):
                return G.reject("alerts", f"unknown device {did!r}; use FLEET for fleet-wide alerts")
    if msg := G.consume("alerts", f"{severity}/{category} {did or 'fleet'} {title}"):
        return msg
    with session_scope() as db:
        a = detection.raise_alert(db, device_id=did, severity=severity, category=category,
                                  title=title, message=message, source=source,
                                  recommended_action=G.clean_text(recommended_action, 500), dedupe_minutes=60)
        return f"Alert #{a.id} recorded ({severity}/{category}) for {did or 'fleet'}."


def create_maintenance_recommendation(device_id: str, priority: str, action: str, reason: str,
                                      source: str = "crewai-agent") -> str:
    priority = str(priority).lower().strip()
    device_id, action = G.clean_text(device_id, 64), G.clean_text(action, 200)
    if priority not in VALID_PRIORITY:
        return G.reject("recommendations", f"priority must be one of {sorted(VALID_PRIORITY)}")
    if len(action) < 3:
        return G.reject("recommendations", "action is empty")
    with session_scope() as db:
        if not db.scalar(select(Device.id).where(Device.device_id == device_id)):
            return G.reject("recommendations", f"unknown device {device_id!r}")
    if msg := G.consume("recommendations", f"{priority} {device_id} {action}"):
        return msg
    with session_scope() as db:
        rec = detection.recommend_maintenance(db, device_id=device_id, priority=priority,
                                              action=action, reason=G.clean_text(reason, 1000), source=source)
        return "Recommendation recorded." if rec else "An identical pending recommendation already exists."


def quarantine_device(device_id: str, reason: str, source: str = "crewai-agent") -> str:
    """Asks a person to quarantine a device (its data is then treated as untrusted). With
    AGENT_QUARANTINE_NEEDS_APPROVAL=false it happens at once. Credential revocation is deliberately
    NOT exposed to agents: it stays a human decision."""
    device_id, reason = G.clean_text(device_id, 64), G.clean_text(reason, 1000)
    evidence = G.quarantine_evidence(device_id)
    if evidence is None:
        return G.reject("quarantines", f"no evidence of compromise for {device_id!r} in the database "
                                       "(needs signature/replay/impersonation failures or a critical tamper/firmware alert)")
    with session_scope() as db:
        d = db.scalar(select(Device).where(Device.device_id == device_id))
        if d.status == "quarantined":
            return f"{device_id} is already quarantined."
        if config.AGENT_QUARANTINE_NEEDS_APPROVAL and approvals.pending_for(db, device_id):
            req = approvals.request_quarantine(db, device_id=device_id, reason=reason, evidence=evidence, source=source)
            return f"Request #{req.id} already waits for human approval. {device_id} is NOT quarantined yet."
    if msg := G.consume("quarantines", f"{device_id}: {evidence}"):
        return msg
    with session_scope() as db:
        if config.AGENT_QUARANTINE_NEEDS_APPROVAL:
            req = approvals.request_quarantine(db, device_id=device_id, reason=reason, evidence=evidence, source=source)
            return f"Request #{req.id} sent for human approval. {device_id} is NOT quarantined yet."
        d = db.scalar(select(Device).where(Device.device_id == device_id))
        approvals.apply_quarantine(db, d, reason=reason, evidence=evidence, source=source)
        return f"{d.device_id} quarantined."
