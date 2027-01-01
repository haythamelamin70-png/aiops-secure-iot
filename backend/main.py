"""FastAPI backend: secure telemetry ingestion, REST API for the dashboard,
background AIOps loop and agent scheduler.

Run:  python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Path, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from . import api_guardrails, approvals, config, detection, security, dashboard_session, workspace, iot_discovery
from .agents.guardrails import QUARANTINE_RELEASED, clean_text
from .agents.runner import close_interrupted_runs, resolve_mode, run_agents
from .database import engine, get_db, session_scope
from .models import (
    AgentRun, Alert, ApprovalRequest, AuthEvent, AuthStatus, Device, FirmwareVersion, MaintenanceRecommendation,
    SensorReading, utcnow,
)
from .seed import init_db

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("aiops")
DASHBOARD = config.BASE_DIR / "dashboard" / "index.html"


# --------------------------------------------------------------------------- background loops
def _housekeeping(purge: bool) -> None:
    with session_scope() as db:
        gone = detection.refresh_device_states(db)
        security.purge_old_nonces(db)
        detection.resolve_stale_alerts(db)
        approvals.expire_old(db)
        if purge:
            iot_discovery.purge(db)
        if purge and (removed := detection.purge_old_data(db)):
            log.info("Data retention: removed %d old rows", removed)
    if gone:
        log.warning("Devices went offline: %s", gone)


async def _housekeeping_loop():
    last_purge = 0.0
    while True:
        try:
            purge = not last_purge or time.monotonic() - last_purge > 3600
            if purge:
                last_purge = time.monotonic()
            await asyncio.to_thread(_housekeeping, purge)  # in a thread: no request waits for the database work
        except Exception:
            log.exception("housekeeping failed")
        await asyncio.sleep(15)


async def _agent_loop():
    await asyncio.sleep(min(60, config.AGENT_INTERVAL_SECONDS))
    while True:
        try:
            await asyncio.to_thread(run_agents, "scheduled")
        except Exception:
            log.exception("scheduled agent run failed")
        interval = config.AGENT_INTERVAL_SECONDS
        if resolve_mode()[0] == "crewai":  # paid LLM calls: enforce a minimum interval
            interval = max(interval, config.CREW_INTERVAL_SECONDS)
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    api_guardrails.enforce_production_config()
    for problem in api_guardrails.check_production_config():
        log.warning("Security configuration: %s", problem)
    init_db()
    security.migrate_signing_secrets()
    if n := close_interrupted_runs():
        log.warning("Marked %d interrupted agent run(s) as failed", n)
    mode, why = resolve_mode()
    log.info("Agent mode: %s (%s)", mode, why)
    tasks = [asyncio.create_task(_housekeeping_loop())]
    if config.AGENT_INTERVAL_SECONDS > 0:
        tasks.append(asyncio.create_task(_agent_loop()))
    yield
    for t in tasks:
        t.cancel()


_docs = config.APP_ENV != "production"
app = FastAPI(title="AIOps Secure IoT & Electronics Monitoring", version="1.7.0", lifespan=lifespan,
              docs_url="/docs" if _docs else None, redoc_url=None, openapi_url="/openapi.json" if _docs else None)
app.include_router(dashboard_session.router)
app.add_middleware(api_guardrails.GuardrailMiddleware)
app.add_middleware(CORSMiddleware, allow_origins=config.CORS_ORIGINS, allow_methods=["GET", "POST"],
                   allow_headers=["Content-Type", "X-Admin-Token", "X-Device-Id", "X-API-Key", "X-Timestamp",
                                  "X-Nonce", "X-Signature"])


def require_admin(request: Request, x_admin_token: Optional[str] = Header(default=None)):
    ip = api_guardrails.client_ip(request)
    if api_guardrails.admin_locked(ip):
        raise HTTPException(status_code=429, detail="Too many invalid admin tokens; try again later.")
    if not x_admin_token and dashboard_session.browser_authorized(request):
        return
    if config.ADMIN_TOKEN and not (
            x_admin_token and hmac.compare_digest(x_admin_token.encode(), config.ADMIN_TOKEN.encode())):
        if x_admin_token:  # a missing token is not a guess
            api_guardrails.record_admin_failure(ip)
            log.warning("Invalid admin token from %s on %s", ip, request.url.path)
        raise HTTPException(status_code=401, detail="Admin token required (X-Admin-Token header).")


def require_read(request: Request, x_admin_token: Optional[str] = Header(default=None)):
    """Optional protection of the dashboard's read API (REQUIRE_AUTH_FOR_READS=true)."""
    if config.APP_ENV == "production" or config.REQUIRE_AUTH_FOR_READS:
        require_admin(request, x_admin_token)


app.include_router(workspace.router, dependencies=[Depends(require_admin)])
app.include_router(iot_discovery.ingest_router)
app.include_router(iot_discovery.admin_router, dependencies=[Depends(require_admin)])

READ = [Depends(require_read)]
RowId = Annotated[int, Path(ge=1, le=2**31 - 1)]  # range of the database's integer primary keys


def iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.replace(tzinfo=timezone.utc).isoformat() if dt else None


# --------------------------------------------------------------------------- schemas
class RegisterIn(BaseModel):
    device_id: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    name: Optional[str] = Field(None, max_length=120)  # limits match the column sizes in models.py
    device_type: Optional[str] = Field(None, max_length=40)
    zone: Optional[str] = Field(None, max_length=60)
    location: Optional[str] = Field(None, max_length=120)
    reinstate: bool = False  # must be true to give a revoked device new credentials

    @field_validator("name", "device_type", "zone", "location")
    @classmethod
    def _no_nul(cls, v):
        if v and "\x00" in v:
            raise ValueError("NUL characters are not allowed")
        return v


class DecisionIn(BaseModel):
    note: str = Field("", max_length=500)


class TelemetryIn(BaseModel):
    # Guardrail: bounds are deliberately wide (physically impossible values must still reach the
    # spoofing detector) but reject NaN/inf, absurd magnitudes and oversized strings.
    model_config = ConfigDict(extra="ignore", allow_inf_nan=False, str_max_length=64)
    device_id: str = Field(max_length=64)
    timestamp: Optional[float | str] = None
    temperature_c: Optional[float] = Field(None, ge=-1000, le=1000)
    humidity_pct: Optional[float] = Field(None, ge=-1000, le=1000)
    battery_pct: Optional[float] = Field(None, ge=-1000, le=1000)
    battery_voltage_v: Optional[float] = Field(None, ge=-1000, le=1000)
    supply_voltage_v: Optional[float] = Field(None, ge=-10000, le=10000)
    current_a: Optional[float] = Field(None, ge=-10000, le=10000)
    vibration_mm_s: Optional[float] = Field(None, ge=-1000, le=1000)
    rssi_dbm: Optional[float] = Field(None, ge=-200, le=50)
    internal_temp_c: Optional[float] = Field(None, ge=-1000, le=1000)
    firmware_version: Optional[str] = Field(None, max_length=32, pattern=r"^[A-Za-z0-9._+\-]+$")
    tamper_flag: bool = False
    error_code: int = Field(0, ge=0, le=65535)


def _parse_ts(ts) -> datetime:
    now = utcnow()
    try:
        if isinstance(ts, (int, float)) or (isinstance(ts, str) and ts.replace(".", "", 1).isdigit()):
            dt = datetime.fromtimestamp(float(ts), timezone.utc).replace(tzinfo=None)
        elif isinstance(ts, str):
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
        else:
            return now
    except (ValueError, OverflowError, OSError):
        return now
    return dt if abs((now - dt).total_seconds()) <= config.MAX_CLOCK_SKEW_SECONDS else now


# --------------------------------------------------------------------------- device API
@app.post("/api/v1/devices/register", dependencies=[Depends(require_admin)], tags=["devices"])
def register_device(body: RegisterIn, request: Request, db: Session = Depends(get_db)):
    """Provision a device (or rotate its credentials). Returns the API key and signing secret once.
    Revoking is a person's decision, so routine re-registration does not undo it: that needs
    "reinstate": true."""
    device = db.scalar(select(Device).where(Device.device_id == body.device_id))
    if device and device.auth and device.auth.auth_state == "revoked":
        if not body.reinstate:
            raise HTTPException(409, 'device is revoked; send "reinstate": true to give it new credentials')
        security.record_event(db, device.device_id, api_guardrails.client_ip(request), True, "credentials_reinstated")
    if device is None:
        device = Device(device_id=body.device_id, name=body.name or body.device_id,
                        device_type=body.device_type or "env_sensor", zone=body.zone or "Unassigned",
                        location=body.location or "", status="provisioned")
        db.add(device)
        db.flush()
    creds = security.issue_credentials(db, device)
    db.commit()
    return creds


@app.post("/api/v1/devices/{device_id}/revoke", dependencies=[Depends(require_admin)], tags=["devices"])
def revoke_device(device_id: str, request: Request, db: Session = Depends(get_db)):
    auth = db.scalar(select(AuthStatus).where(AuthStatus.device_id == device_id))
    if not auth:
        raise HTTPException(404, "unknown device")
    auth.auth_state = "revoked"
    security.record_event(db, device_id, api_guardrails.client_ip(request), True, "credentials_revoked")
    db.commit()
    return {"device_id": device_id, "auth_state": "revoked"}


@app.post("/api/v1/devices/{device_id}/release", dependencies=[Depends(require_admin)], tags=["devices"])
def release_device(device_id: str, request: Request, db: Session = Depends(get_db)):
    """Human decision: trust a quarantined device again. Earlier evidence stops counting; new
    evidence (or a device that still reports tampering / unapproved firmware) re-quarantines it."""
    device = db.scalar(select(Device).where(Device.device_id == device_id))
    if not device:
        raise HTTPException(404, "unknown device")
    if device.status != "quarantined":
        raise HTTPException(409, "device is not quarantined")
    silent = not device.last_seen or (utcnow() - device.last_seen).total_seconds() > config.OFFLINE_AFTER_SECONDS
    device.status = "offline" if silent else "online"
    security.record_event(db, device_id, api_guardrails.client_ip(request), True, QUARANTINE_RELEASED)
    for a in db.scalars(select(Alert).where(Alert.device_id == device_id, Alert.status != "resolved",
                                            Alert.title == approvals.QUARANTINED_TITLE)):
        a.status, a.updated_at = "resolved", utcnow()
    approvals.close_on_release(db, device_id, decided_from=api_guardrails.client_ip(request))
    db.flush()
    device.health_score = detection.compute_health(db, device)
    db.commit()
    return {"device_id": device_id, "status": device.status}


@app.post("/api/v1/telemetry", tags=["devices"])
async def ingest(request: Request,
                 x_device_id: str = Header(default=""), x_api_key: str = Header(default=""),
                 x_timestamp: str = Header(default=""), x_nonce: str = Header(default=""),
                 x_signature: str = Header(default="")):
    body = await request.body()
    if len(body) > config.MAX_BODY_BYTES:  # also enforced for chunked bodies without Content-Length
        return JSONResponse(status_code=413, content={"status": "rejected", "reason": "payload_too_large"})
    ip = api_guardrails.client_ip(request)
    return await asyncio.to_thread(_ingest_sync, body, ip, x_device_id, x_api_key, x_timestamp, x_nonce, x_signature)


def _ingest_sync(body: bytes, ip: str, device_id: str, api_key: str, ts: str, nonce: str, sig: str):
    with session_scope() as db:
        res = security.authenticate(db, device_id=device_id, api_key=api_key, timestamp=ts, nonce=nonce,
                                    signature=sig, body=body, source_ip=ip)
        if not res.ok:
            if res.security_alert:
                sev, title, msg = res.security_alert
                details = dict(severity=sev, title=title, message=msg, source="auth-gateway",
                               recommended_action="Investigate source IP; rotate or revoke credentials.")
                if res.device is None:
                    detection.raise_rogue_alert(db, device_id=device_id[:64] or "<missing>", **details)
                else:
                    detection.raise_alert(db, device_id=device_id, category="security", **details)
            code = 423 if res.reason == "locked" else 401
            return JSONResponse(status_code=code, content={"status": "rejected", "reason": res.reason})

        try:
            payload = TelemetryIn.model_validate(json.loads(body))
        except (ValueError, RecursionError) as exc:  # bad JSON, bad UTF-8 or schema violation
            return JSONResponse(status_code=422, content={"status": "rejected", "reason": "invalid_payload",
                                                          "detail": str(exc)[:300]})
        device = res.device
        if device.device_type == iot_discovery.GATEWAY_TYPE:
            return JSONResponse(status_code=403, content={"status": "rejected", "reason": "use_discovery_endpoint"})
        if payload.device_id != device.device_id:
            security.record_event(db, device.device_id, ip, False, "identity_mismatch")
            detection.raise_alert(db, device_id=device.device_id, severity="critical", category="security",
                                  title="Device identity mismatch",
                                  message=f"{device.device_id} credentials used to submit data for "
                                          f"{payload.device_id!r} (impersonation attempt).", source="auth-gateway")
            return JSONResponse(status_code=403, content={"status": "rejected", "reason": "identity_mismatch"})

        # A heartbeat with no useful measurement must not look like normal telemetry.
        required = {"env_sensor": ("temperature_c", "humidity_pct"),
                    "cold_chain": ("temperature_c", "humidity_pct"),
                    "motor_monitor": ("vibration_mm_s", "current_a"),
                    "power_monitor": ("supply_voltage_v", "current_a")}
        fields = required.get(device.device_type, ("temperature_c", "humidity_pct", "vibration_mm_s",
                                                    "supply_voltage_v", "current_a", "battery_pct"))
        if not any(getattr(payload, field) is not None for field in fields):
            return JSONResponse(status_code=422, content={"status": "rejected", "reason": "missing_measurement"})
        # Serialize with a concurrent operator quarantine on PostgreSQL.
        db.refresh(device, with_for_update=True)
        data = payload.model_dump(exclude={"device_id", "timestamp"})
        reading = SensorReading(device_id=device.device_id, recorded_at=_parse_ts(payload.timestamp),
                                trusted=device.status != "quarantined", **data)
        db.add(reading)
        db.flush()
        if reading.trusted:
            findings = detection.analyze_reading(db, device, reading)
            if device.status == "quarantined":
                reading.trusted = False
        else:
            findings = ["Quarantined device: reading retained for investigation"]
            reading.anomaly_flag, reading.anomaly_score = True, 0.0
            reading.anomaly_reasons = findings[0]
        db.flush()
        device.last_seen = utcnow()
        detection.device_is_back(db, device.device_id)
        detection.set_status(db, device, "degraded" if reading.anomaly_flag else "online")
        device.health_score = detection.compute_health(db, device)
        return {"status": "accepted", "reading_id": reading.id, "anomaly": reading.anomaly_flag,
                "anomaly_score": reading.anomaly_score, "trusted": reading.trusted, "findings": findings, "health": device.health_score}


# --------------------------------------------------------------------------- dashboard API
def _device_dict(d: Device) -> dict:
    return {"device_id": d.device_id, "name": d.name, "type": d.device_type, "zone": d.zone,
            "location": d.location, "model": d.model, "manufacturer": d.manufacturer, "status": d.status,
            "firmware": d.current_firmware, "health": d.health_score, "last_seen": iso(d.last_seen),
            "auth_state": d.auth.auth_state if d.auth else "unprovisioned",
            "envelope": {"temp": [d.temp_min, d.temp_max], "humidity": [d.hum_min, d.hum_max]}}


@app.get("/api/summary", dependencies=READ, tags=["dashboard"])
def summary(db: Session = Depends(get_db)):
    devices = db.scalars(select(Device)).all()
    since = utcnow() - timedelta(minutes=15)
    # recorded_at is indexed (received_at is not): this runs on every dashboard refresh
    total = db.scalar(select(func.count()).select_from(SensorReading).where(SensorReading.recorded_at >= since, SensorReading.trusted.is_(True))) or 0
    anomalies = db.scalar(select(func.count()).select_from(SensorReading).where(
        SensorReading.recorded_at >= since, SensorReading.trusted.is_(True), SensorReading.anomaly_flag.is_(True))) or 0
    fails = db.scalar(select(func.count()).select_from(AuthEvent).where(
        AuthEvent.timestamp >= utcnow() - timedelta(hours=1), AuthEvent.success.is_(False))) or 0
    sev = dict(db.execute(select(Alert.severity, func.count()).where(Alert.status == "open")
                          .group_by(Alert.severity)).all())
    cat = dict(db.execute(select(Alert.category, func.count()).where(Alert.status == "open")
                          .group_by(Alert.category)).all())
    status = {}
    for d in devices:
        status[d.status] = status.get(d.status, 0) + 1
    last_run = db.scalar(select(AgentRun).order_by(AgentRun.id.desc()).limit(1))
    mode, why = resolve_mode()
    return {
        "devices": len(devices), "status": status,
        "avg_health": round(sum(d.health_score for d in devices) / len(devices), 1) if devices else 0,
        "readings_15m": total, "anomalies_15m": anomalies,
        "anomaly_rate_15m": round(anomalies / total, 3) if total else 0,
        "failed_auth_1h": fails, "open_alerts": sev, "open_alerts_by_category": cat,
        "agent_mode": mode, "agent_mode_reason": why,
        "last_agent_run": _run_dict(last_run) if last_run else None, "server_time": iso(utcnow()),
    }


@app.get("/api/devices", dependencies=READ, tags=["dashboard"])
def list_devices(db: Session = Depends(get_db)):
    devices = db.scalars(select(Device).order_by(Device.device_id)).all()
    latest = {}
    for d in devices:
        r = db.scalar(select(SensorReading).where(SensorReading.device_id == d.device_id, SensorReading.trusted.is_(True))
                      .order_by(SensorReading.recorded_at.desc()).limit(1))
        latest[d.device_id] = _reading_dict(r) if r else None
    return [{**_device_dict(d), "latest": latest[d.device_id]} for d in devices]


@app.get("/api/devices/{device_id}", dependencies=READ, tags=["dashboard"])
def device_detail(device_id: str, db: Session = Depends(get_db)):
    rep = detection.device_report(db, device_id)
    if "error" in rep:
        raise HTTPException(404, rep["error"])
    return rep


def _reading_dict(r: SensorReading) -> dict:
    return {"id": r.id, "device_id": r.device_id, "t": iso(r.recorded_at), "temperature_c": r.temperature_c,
            "humidity_pct": r.humidity_pct, "battery_pct": r.battery_pct, "battery_voltage_v": r.battery_voltage_v,
            "supply_voltage_v": r.supply_voltage_v, "current_a": r.current_a, "vibration_mm_s": r.vibration_mm_s,
            "rssi_dbm": r.rssi_dbm, "internal_temp_c": r.internal_temp_c, "firmware": r.firmware_version,
            "trusted": r.trusted, "tamper": r.tamper_flag, "error_code": r.error_code, "anomaly": r.anomaly_flag,
            "anomaly_score": r.anomaly_score, "reasons": r.anomaly_reasons}


@app.get("/api/readings", dependencies=READ, tags=["dashboard"])
def readings(device_id: Optional[str] = None, minutes: int = Query(30, ge=1, le=1440),
             anomalies_only: bool = False, include_untrusted: bool = False, limit: int = Query(500, ge=1, le=5000), db: Session = Depends(get_db)):
    q = select(SensorReading).where(SensorReading.recorded_at >= utcnow() - timedelta(minutes=minutes))
    if not include_untrusted:
        q = q.where(SensorReading.trusted.is_(True))
    if device_id:
        q = q.where(SensorReading.device_id == device_id)
    if anomalies_only:
        q = q.where(SensorReading.anomaly_flag.is_(True))
    rows = db.scalars(q.order_by(SensorReading.recorded_at.desc()).limit(limit)).all()
    return [_reading_dict(r) for r in rows]


@app.get("/api/timeseries", dependencies=READ, tags=["dashboard"])
def timeseries(metric: str = "temperature_c", minutes: int = Query(30, ge=1, le=1440),
               zone: Optional[str] = Query(None, max_length=60), max_points: int = Query(400, ge=10, le=5000),
               db: Session = Depends(get_db)):
    """Per-device series, thinned to about max_points each (anomalous points are preferred)."""
    if metric not in detection.STAT_METRICS + ("battery_pct", "rssi_dbm", "internal_temp_c"):
        raise HTTPException(400, "unknown metric")
    col = getattr(SensorReading, metric)
    q = (select(SensorReading.device_id, SensorReading.recorded_at, col, SensorReading.anomaly_flag)
         .where(SensorReading.recorded_at >= utcnow() - timedelta(minutes=minutes), col.is_not(None),
                SensorReading.trusted.is_(True)))
    if zone:
        q = q.where(SensorReading.device_id.in_(select(Device.device_id).where(Device.zone == zone)))
    out: dict[str, list] = {}
    for did, t, v, an in db.execute(q.order_by(SensorReading.recorded_at)):
        out.setdefault(did, []).append([t, v, an])
    return {did: [[iso(t), v, an] for t, v, an in _thin(pts, max_points)] for did, pts in out.items()}


def _thin(points: list, limit: int) -> list:
    if len(points) <= limit:
        return points
    step = -(-len(points) // limit)  # ceiling division
    buckets = (points[i:i + step] for i in range(0, len(points) - 1, step))
    return [next((p for p in b if p[2]), b[0]) for b in buckets] + [points[-1]]


@app.get("/api/alerts", dependencies=READ, tags=["dashboard"])
def alerts(status: Optional[str] = None, category: Optional[str] = Query(None, max_length=200),
           limit: int = Query(100, ge=1, le=1000), db: Session = Depends(get_db)):
    q = select(Alert)
    if status:
        q = q.where(Alert.status == status)
    if category:
        q = q.where(Alert.category.in_([c.strip() for c in category.split(",") if c.strip()]))
    rows = db.scalars(q.order_by(Alert.updated_at.desc()).limit(limit)).all()
    return [{"id": a.id, "device_id": a.device_id, "created_at": iso(a.created_at), "updated_at": iso(a.updated_at),
             "severity": a.severity, "category": a.category, "title": a.title, "message": a.message,
             "source": a.source, "status": a.status, "occurrences": a.occurrences,
             "recommended_action": a.recommended_action} for a in rows]


@app.post("/api/alerts/{alert_id}/{action}", dependencies=[Depends(require_admin)], tags=["dashboard"])
def update_alert(alert_id: RowId, action: str, db: Session = Depends(get_db)):
    states = {"ack": "acknowledged", "resolve": "resolved", "reopen": "open"}
    if action not in states:
        raise HTTPException(400, "action must be ack|resolve|reopen")
    a = db.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "alert not found")
    a.status = states[action]
    a.updated_at = utcnow()
    db.commit()
    return {"id": a.id, "status": a.status}


@app.get("/api/recommendations", dependencies=READ, tags=["dashboard"])
def recommendations(status: Optional[str] = Query("pending", max_length=60), db: Session = Depends(get_db)):
    q = select(MaintenanceRecommendation)
    if status:
        q = q.where(MaintenanceRecommendation.status.in_([s.strip() for s in status.split(",")]))
    rows = db.scalars(q.order_by(MaintenanceRecommendation.created_at.desc()).limit(200)).all()
    return [{"id": m.id, "device_id": m.device_id, "created_at": iso(m.created_at), "priority": m.priority,
             "action": m.action, "reason": m.reason, "source": m.source, "status": m.status} for m in rows]


@app.post("/api/recommendations/{rec_id}/{action}", dependencies=[Depends(require_admin)], tags=["dashboard"])
def update_recommendation(rec_id: RowId, action: str, db: Session = Depends(get_db)):
    states = {"schedule": "scheduled", "done": "done", "reopen": "pending"}
    if action not in states:
        raise HTTPException(400, "action must be schedule|done|reopen")
    rec = db.get(MaintenanceRecommendation, rec_id)
    if not rec:
        raise HTTPException(404, "recommendation not found")
    rec.status = states[action]
    db.commit()
    return {"id": rec.id, "status": rec.status}


@app.get("/api/approvals", dependencies=READ, tags=["approvals"])
def list_approvals(status: str = Query("pending", max_length=60), limit: int = Query(50, ge=1, le=200),
                   db: Session = Depends(get_db)):
    q = select(ApprovalRequest).where(ApprovalRequest.status.in_([s.strip() for s in status.split(",")]))
    return [_approval_dict(r) for r in db.scalars(q.order_by(ApprovalRequest.id.desc()).limit(limit))]


def _approval_dict(r: ApprovalRequest) -> dict:
    return {"id": r.id, "created_at": iso(r.created_at), "requested_at": iso(r.requested_at), "action": r.action,
            "device_id": r.device_id, "reason": r.reason, "evidence": r.evidence, "source": r.source,
            "status": r.status, "decided_at": iso(r.decided_at), "note": r.decision_note}


@app.post("/api/approvals/{request_id}/{decision}", dependencies=[Depends(require_admin)], tags=["approvals"])
def decide_approval(request_id: RowId, decision: Literal["approve", "reject"], request: Request,
                    body: Optional[DecisionIn] = None, db: Session = Depends(get_db)):
    """Human decision on an action an agent asked for. Nothing happens to the device before "approve"."""
    try:
        req = approvals.decide(db, request_id, approve=decision == "approve",
                               note=clean_text(body.note if body else ""), decided_from=api_guardrails.client_ip(request))
    except approvals.DecisionError as exc:
        db.rollback()
        raise HTTPException(exc.status, exc.message)
    db.commit()
    return _approval_dict(req)


@app.get("/api/firmware", dependencies=READ, tags=["dashboard"])
def firmware(db: Session = Depends(get_db)):
    catalog = db.scalars(select(FirmwareVersion).order_by(FirmwareVersion.device_type, FirmwareVersion.version)).all()
    return {"compliance": detection.firmware_compliance(db),
            "catalog": [{"device_type": f.device_type, "version": f.version, "latest": f.is_latest,
                         "approved": f.is_approved, "vulnerable": f.is_vulnerable, "cves": f.cve_ids,
                         "notes": f.notes, "release_date": iso(f.release_date)} for f in catalog]}


@app.get("/api/auth", dependencies=READ, tags=["dashboard"])
def auth_overview(db: Session = Depends(get_db)):
    rows = db.scalars(select(AuthStatus).order_by(AuthStatus.device_id)).all()
    events = db.scalars(select(AuthEvent).where(AuthEvent.success.is_(False))
                        .order_by(AuthEvent.timestamp.desc()).limit(50)).all()
    return {
        "status": [{"device_id": a.device_id, "auth_state": a.auth_state, "last_auth_at": iso(a.last_auth_at),
                    "last_result": a.last_auth_result, "total_failures": a.total_failures,
                    "consecutive_failures": a.consecutive_failures, "locked_until": iso(a.locked_until),
                    "key_expires_at": iso(a.key_expires_at), "last_source_ip": a.last_source_ip} for a in rows],
        "recent_failures": [{"device_id": e.device_id, "t": iso(e.timestamp), "ip": e.source_ip,
                             "reason": e.reason} for e in events],
    }


def _run_dict(r: AgentRun) -> dict:
    try:
        report = json.loads(r.report) if r.report else None
    except json.JSONDecodeError:
        report = {"raw": r.report}
    return {"id": r.id, "started_at": iso(r.started_at), "finished_at": iso(r.finished_at), "mode": r.mode,
            "trigger": r.trigger, "status": r.status, "risk_level": r.risk_level, "summary": r.summary,
            "report": report, "error": r.error[:2000]}


@app.get("/api/agents/runs", dependencies=READ, tags=["agents"])
def agent_runs(limit: int = Query(10, ge=1, le=100), db: Session = Depends(get_db)):
    return [_run_dict(r) for r in db.scalars(select(AgentRun).order_by(AgentRun.id.desc()).limit(limit)).all()]


@app.post("/api/agents/run", dependencies=[Depends(require_admin)], tags=["agents"])
async def trigger_agents():
    run_id = await asyncio.to_thread(run_agents, "manual")
    if run_id is None:
        raise HTTPException(409, "An agent run is already in progress.")
    with session_scope() as db:
        return _run_dict(db.get(AgentRun, run_id))


@app.get("/api/health", tags=["system"])
def health(db: Session = Depends(get_db)):
    """Liveness + readiness: also checks the SQL database connection."""
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:  # pragma: no cover - only when the DB is down
        raise HTTPException(503, f"database unavailable: {type(exc).__name__}")
    return {"status": "ok", "database": engine.dialect.name, "time": iso(utcnow())}


# Only known simulated device IDs and approved measurement fields are public.
# Never expose raw telemetry records, device credentials, reports, or security findings.
DEMO_IDS = ("ENV-A01", "ENV-A02", "ENV-B01", "ENV-B02", "CLD-C01", "CLD-C02", "CLD-C03",
            "MTR-D01", "MTR-D02", "MTR-D03", "PWR-E01", "PWR-E02")

@app.get("/api/public/demo", tags=["public"])
def public_demo(db: Session = Depends(get_db)):
    rows = []
    since = utcnow() - timedelta(minutes=15)
    for idx, did in enumerate(DEMO_IDS, 1):
        r = db.execute(select(SensorReading.temperature_c, SensorReading.humidity_pct,
                              SensorReading.supply_voltage_v, SensorReading.vibration_mm_s)
                       .where(SensorReading.device_id == did, SensorReading.trusted.is_(True),
                              SensorReading.recorded_at >= since)
                       .order_by(SensorReading.recorded_at.desc()).limit(1)).first()
        rows.append({"sensor": f"Demo sensor {idx}", "reporting": r is not None,
                     "temperature_c": r[0] if r else None, "humidity_pct": r[1] if r else None,
                     "voltage_v": r[2] if r else None, "vibration_mm_s": r[3] if r else None})
    return {"simulated": True, "sensors": rows}


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(DASHBOARD.parent / "public.html", headers={"Cache-Control": "no-store"})


@app.get("/admin", include_in_schema=False)
def admin_dashboard():
    return FileResponse(DASHBOARD, headers={"Cache-Control": "no-store"})
