"""Human in the loop: agents ask, a person decides.

An agent that wants to quarantine a device creates an approval request. Nothing happens to the device
until someone with the admin token approves it. Requests that nobody answers expire without effect.
"""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from . import config, detection
from .models import Alert, ApprovalRequest, Device, utcnow

WAITING_TITLE = "Approval needed: quarantine device"
QUARANTINED_TITLE = "Device quarantined by security agent"


class DecisionError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def pending_for(db: Session, device_id: str) -> ApprovalRequest | None:
    return db.scalar(select(ApprovalRequest).where(
        ApprovalRequest.device_id == device_id, ApprovalRequest.status == "pending").limit(1))


def last_rejection(db: Session, device_id: str):
    """When the evidence in the last rejected request was collected: a person has reviewed everything
    up to that moment, so it cannot justify a new request."""
    return db.scalar(select(func.max(ApprovalRequest.requested_at)).where(
        ApprovalRequest.device_id == device_id, ApprovalRequest.status == "rejected"))


def request_quarantine(db: Session, *, device_id: str, reason: str, evidence: str, source: str) -> ApprovalRequest:
    """Create a request or return the existing immutable proposal awaiting review."""
    expire_old(db)
    req = pending_for(db, device_id)
    if req:
        return req
    req = ApprovalRequest(action="quarantine", device_id=device_id, reason=reason, evidence=evidence, source=source)
    db.add(req)
    db.flush()
    detection.raise_alert(db, device_id=device_id, severity="critical", category="security", title=WAITING_TITLE,
                          message=f"An agent asks to quarantine {device_id}: {reason} [evidence: {evidence}]",
                          source=source, recommended_action="Approve or reject the request on the dashboard.")
    return req


def apply_quarantine(db: Session, device: Device, *, reason: str, evidence: str, source: str) -> None:
    device.status = "quarantined"
    detection.raise_alert(db, device_id=device.device_id, severity="critical", category="security",
                          title=QUARANTINED_TITLE, message=f"{reason} [evidence: {evidence}]", source=source,
                          recommended_action="Human review required before releasing or revoking credentials.",
                          dedupe_minutes=120)


def _close_waiting_alert(db: Session, device_id: str) -> None:
    for a in db.scalars(select(Alert).where(Alert.device_id == device_id, Alert.title == WAITING_TITLE,
                                            Alert.status != "resolved")):
        a.status, a.updated_at = "resolved", utcnow()


def decide(db: Session, request_id: int, *, approve: bool, note: str, decided_from: str) -> ApprovalRequest:
    expire_old(db)
    # The status check is part of the UPDATE, so two people deciding together cannot both succeed.
    changed = db.execute(update(ApprovalRequest).where(
        ApprovalRequest.id == request_id, ApprovalRequest.status == "pending",
        ApprovalRequest.action == "quarantine").values(
        status="approved" if approve else "rejected", decided_at=utcnow(), decision_note=note,
        decided_from=decided_from)).rowcount
    req = db.get(ApprovalRequest, request_id, populate_existing=True)
    if req is None:
        raise DecisionError(404, "approval request not found")
    if not changed:
        if req.action != "quarantine":
            raise DecisionError(409, "unsupported approval action")
        raise DecisionError(409, f"this request is already {req.status}")
    if approve:
        device = db.scalar(select(Device).where(Device.device_id == req.device_id))
        if device is None:
            raise DecisionError(409, "the device no longer exists")
        if device.status != "quarantined":
            apply_quarantine(db, device, reason=req.reason, evidence=req.evidence, source=req.source)
    _close_waiting_alert(db, req.device_id)
    db.flush()
    if device := db.scalar(select(Device).where(Device.device_id == req.device_id)):
        device.health_score = detection.compute_health(db, device)
    return req


def close_on_release(db: Session, device_id: str, *, decided_from: str) -> None:
    """Releasing a device also answers a request that is still waiting for it: the person trusts the device."""
    db.execute(update(ApprovalRequest).where(
        ApprovalRequest.device_id == device_id, ApprovalRequest.status == "pending").values(
        status="rejected", decided_at=utcnow(), decision_note="Closed: the device was released.",
        decided_from=decided_from).execution_options(synchronize_session=False))
    _close_waiting_alert(db, device_id)


def expire_old(db: Session) -> int:
    """Close requests nobody answered. Expiry never performs the action."""
    if config.APPROVAL_EXPIRE_HOURS <= 0:
        return 0
    cutoff = utcnow() - timedelta(hours=config.APPROVAL_EXPIRE_HOURS)
    # Atomic conditional transition: expiry cannot overwrite an approval made concurrently.
    old = db.execute(update(ApprovalRequest).where(
        ApprovalRequest.status == "pending", ApprovalRequest.requested_at <= cutoff
    ).values(status="expired", decided_at=utcnow()).returning(ApprovalRequest.device_id)).scalars().all()
    for device_id in set(old):
        if not pending_for(db, device_id):
            _close_waiting_alert(db, device_id)
    db.flush()
    return len(old)
