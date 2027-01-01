"""Authenticated passive IoT discovery: unverified observations, not device enrolment.

A separately provisioned discovery_gateway reports bounded pseudonymous LAN
advertisements. The cloud never scans networks, follows advertised URLs or
automatically trusts/blocks a discovered device.
"""
from __future__ import annotations

import asyncio
import json
import threading
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from . import api_guardrails, config, detection, security
from .database import get_db, session_scope
from .models import AuthEvent, Device, IoTObservation, utcnow

GATEWAY_TYPE = "discovery_gateway"
MAX_OBSERVATIONS = 256
RETENTION_DAYS = 30
_lock = threading.Lock()
ingest_router = APIRouter(tags=["IoT discovery gateway"])
admin_router = APIRouter(prefix="/api/discovery", tags=["IoT detection"])


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    protocol: Literal["mdns", "ssdp"]
    service_hint: Literal["mqtt", "coap", "web", "printer", "media", "home", "generic"]


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    observations: list[Observation] = Field(max_length=32)


class Review(BaseModel):
    status: Literal["reviewed", "dismissed"]


def _wire(row):
    return {"id": row.id, "gateway_id": row.gateway_id,
            "fingerprint": row.fingerprint[:12], "protocol": row.protocol,
            "service_hint": row.service_hint, "sightings": row.sightings,
            "first_seen": row.first_seen.isoformat() + "Z", "last_seen": row.last_seen.isoformat() + "Z",
            "review_status": row.review_status, "identity_verified": False}


def summary(db: Session) -> dict:
    now = utcnow()
    recent = now - timedelta(hours=1)
    live = now - timedelta(seconds=max(120, config.OFFLINE_AFTER_SECONDS))
    def count(model, *where):
        return db.scalar(select(func.count()).select_from(model).where(*where)) or 0
    sensors = Device.device_type != GATEWAY_TYPE
    observed = IoTObservation.last_seen >= recent
    return {
        "registered_devices": count(Device, sensors),
        "reporting_devices": count(Device, sensors, Device.last_seen >= live),
        "gateways_registered": count(Device, Device.device_type == GATEWAY_TYPE),
        "gateways_recently_reporting": count(Device, Device.device_type == GATEWAY_TYPE, Device.last_seen >= live),
        "unknown_device_attempts_1h": count(AuthEvent, AuthEvent.timestamp >= recent, AuthEvent.success.is_(False),
                                            AuthEvent.reason == "unknown_device"),
        "observed_advertisements_1h": count(IoTObservation, observed),
        "pending_review_1h": count(IoTObservation, observed, IoTObservation.review_status == "pending"),
        "retained_pending_review": count(IoTObservation, IoTObservation.review_status == "pending"),
        "protocol_counts": dict(db.execute(select(IoTObservation.protocol, func.count()).where(observed)
                                          .group_by(IoTObservation.protocol)).all()),
        "identity_verified": False,
        "collection": "passive gateway advertisements, not a complete inventory",
    }


def purge(db: Session) -> int:
    result = db.execute(delete(IoTObservation).where(IoTObservation.last_seen < utcnow() - timedelta(days=RETENTION_DAYS)))
    return result.rowcount


def _ingest(body, ip, device_id, api_key, ts, nonce, sig):
    with _lock, session_scope() as db:
        result = security.authenticate(db, device_id=device_id, api_key=api_key, timestamp=ts,
                                       nonce=nonce, signature=sig, body=body, source_ip=ip)
        if not result.ok:
            if result.security_alert:
                sev, title, msg = result.security_alert
                kwargs = dict(severity=sev, title=title, message=msg, source="auth-gateway",
                              recommended_action="Review authentication evidence.")
                if result.device is None:
                    detection.raise_rogue_alert(db, device_id=device_id[:64] or "<missing>", **kwargs)
                else:
                    detection.raise_alert(db, device_id=device_id, category="security", **kwargs)
            return JSONResponse(status_code=423 if result.reason == "locked" else 401,
                                content={"status": "rejected", "reason": result.reason})
        gateway = result.device
        db.refresh(gateway, with_for_update=True)
        if gateway.device_type != GATEWAY_TYPE or gateway.status == "quarantined":
            return JSONResponse(status_code=403, content={"status": "rejected", "reason": "gateway_not_authorised"})
        try:
            batch = Batch.model_validate(json.loads(body))
        except (ValueError, RecursionError):
            return JSONResponse(status_code=422, content={"status": "rejected", "reason": "invalid_discovery_payload"})
        now = utcnow()
        gateway.last_seen = now
        detection.device_is_back(db, gateway.device_id)
        detection.set_status(db, gateway, "online")
        # Serialize per gateway on the production database. Cap storage and deduplicate batches.
        size = db.scalar(select(func.count()).select_from(IoTObservation).where(
            IoTObservation.gateway_id == gateway.device_id)) or 0
        accepted = ignored = 0
        seen = set()
        for item in batch.observations:
            key = (item.fingerprint, item.protocol)
            if key in seen:
                continue
            seen.add(key)
            row = db.scalar(select(IoTObservation).where(IoTObservation.gateway_id == gateway.device_id,
                            IoTObservation.fingerprint == item.fingerprint, IoTObservation.protocol == item.protocol))
            if row is None:
                if size >= MAX_OBSERVATIONS:
                    ignored += 1
                    continue
                row = IoTObservation(gateway_id=gateway.device_id, fingerprint=item.fingerprint,
                                     protocol=item.protocol, service_hint=item.service_hint)
                db.add(row)
                size += 1
            else:
                row.last_seen = now
                row.sightings = min(2_000_000_000, row.sightings + 1)
                if row.service_hint != item.service_hint:
                    row.service_hint = item.service_hint
                    row.review_status = "pending"
                    row.reviewed_at = None
            accepted += 1
        return {"status": "accepted", "observations": accepted, "capacity_ignored": ignored,
                "identity_verified": False}


@ingest_router.post("/api/v1/discovery")
async def ingest(request: Request, x_device_id: str = Header(default=""), x_api_key: str = Header(default=""),
                 x_timestamp: str = Header(default=""), x_nonce: str = Header(default=""),
                 x_signature: str = Header(default="")):
    # Enforce streaming limit even if the reverse proxy did not provide a length.
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > config.MAX_BODY_BYTES:
            return JSONResponse(status_code=413, content={"status": "rejected", "reason": "payload_too_large"})
    return await asyncio.to_thread(_ingest, bytes(body), api_guardrails.client_ip(request),
                                   x_device_id, x_api_key, x_timestamp, x_nonce, x_signature)


@admin_router.get("/overview")
def overview(db: Session = Depends(get_db)):
    rows = db.scalars(select(IoTObservation).order_by(IoTObservation.last_seen.desc()).limit(100)).all()
    return {"summary": summary(db), "observations": [_wire(r) for r in rows],
            "retention_days": RETENTION_DAYS, "cap_per_gateway": MAX_OBSERVATIONS}


@admin_router.post("/observations/{row_id}/review")
def review(row_id: int, payload: Review, db: Session = Depends(get_db)):
    if not 1 <= row_id <= 2**31 - 1:
        raise HTTPException(404, "Observation not found.")
    row = db.get(IoTObservation, row_id, with_for_update=True)
    if row is None:
        raise HTTPException(404, "Observation not found.")
    row.review_status, row.reviewed_at = payload.status, utcnow()
    db.commit()
    return _wire(row)
