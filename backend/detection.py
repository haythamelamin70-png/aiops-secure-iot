"""AIOps analytics engine.

* analyze_reading()  - real-time checks run on every authenticated reading
* compute_health()   - 0..100 device health score
* fleet / device / anomaly / security / firmware / maintenance reports used by
  the agents (both CrewAI tools and the rule-based fallback agents)
"""
from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from datetime import timedelta
from typing import Iterable

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from . import config
from .models import (
    AgentRun, Alert, ApprovalRequest, AuthEvent, AuthStatus, Device, FirmwareVersion,
    MaintenanceRecommendation,
    SensorReading, utcnow,
)

SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}
PRIORITY_RANK = {"low": 0, "medium": 1, "high": 2, "urgent": 3}
# Nominal supply rail per device class (electronics): sensors run on 3.3 V,
# motor monitors on a 24 V DC industrial bus, power monitors on 230 V AC mains.
NOMINAL_SUPPLY_V = {"env_sensor": 3.3, "cold_chain": 3.3, "motor_monitor": 24.0, "power_monitor": 230.0}
SUPPLY_TOLERANCE = 0.10
OFFLINE_TITLE = "Device offline"
MAX_ROGUE_ALERTS = 10    # separate open alerts for unregistered device ids
MAX_ROGUES_REPORTED = 20  # unregistered device ids listed in the agents' security report
STAT_METRICS = ("temperature_c", "humidity_pct", "vibration_mm_s", "supply_voltage_v", "current_a")


def parse_version(v: str | None) -> tuple:
    try:
        return tuple(int(p) for p in (v or "").lstrip("v").split("."))
    except ValueError:
        return ()


# --------------------------------------------------------------------------- alerts
def raise_alert(db: Session, *, device_id: str | None, severity: str, category: str, title: str,
                message: str, source: str = "rule-engine", recommended_action: str = "",
                dedupe_minutes: int = 15) -> Alert:
    """Create an alert, or bump an identical open one (alert de-duplication / noise reduction).
    An open alert collects every repeat. One that a person acknowledged only collects repeats for
    dedupe_minutes: if the problem comes back later, it must be seen again as a new alert."""
    since = utcnow() - timedelta(minutes=dedupe_minutes)
    existing = db.scalar(
        select(Alert).where(Alert.device_id == device_id, Alert.category == category,
                            Alert.title == title, Alert.source == source,
                            or_(Alert.status == "open",
                                and_(Alert.status == "acknowledged", Alert.updated_at >= since))).order_by(Alert.id.desc()).limit(1))
    if existing:
        existing.occurrences += 1
        existing.updated_at = utcnow()
        existing.message = message
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(existing.severity, 0):
            existing.severity = severity
        if recommended_action and not existing.recommended_action:
            existing.recommended_action = recommended_action
        return existing
    alert = Alert(device_id=device_id, severity=severity, category=category, title=title,
                  message=message, source=source, recommended_action=recommended_action)
    db.add(alert)
    db.flush()
    return alert


def raise_rogue_alert(db: Session, *, device_id: str, severity: str, title: str, message: str,
                      source: str, recommended_action: str) -> Alert:
    """Alert for an unregistered device id. The sender chooses the id, so after MAX_ROGUE_ALERTS
    different ids the rest share one fleet-wide alert instead of burying every other problem."""
    open_rogue = (Alert.title == title, Alert.status == "open")
    known = db.scalar(select(Alert.id).where(Alert.device_id == device_id, *open_rogue).limit(1))
    if not known and (db.scalar(select(func.count()).select_from(Alert).where(*open_rogue)) or 0) >= MAX_ROGUE_ALERTS:
        device_id, title = None, "Flood of unregistered device ids"
    return raise_alert(db, device_id=device_id, severity=severity, category="security", title=title,
                       message=message, source=source, recommended_action=recommended_action)


def recommend_maintenance(db: Session, *, device_id: str, priority: str, action: str, reason: str,
                          source: str = "rule-engine") -> MaintenanceRecommendation | None:
    existing = db.scalar(select(MaintenanceRecommendation).where(
        MaintenanceRecommendation.device_id == device_id, MaintenanceRecommendation.action == action,
        MaintenanceRecommendation.status.in_(("pending", "scheduled"))))
    if existing:
        if PRIORITY_RANK.get(priority, 0) > PRIORITY_RANK.get(existing.priority, 0):  # condition got worse
            existing.priority, existing.reason = priority, reason
        return None
    rec = MaintenanceRecommendation(device_id=device_id, priority=priority, action=action,
                                    reason=reason, source=source)
    db.add(rec)
    db.flush()
    return rec


# --------------------------------------------------------------------------- real-time checks
def _robust_z(value: float, history: list[float]) -> float:
    med = statistics.median(history)
    mad = statistics.median(abs(x - med) for x in history)
    scale = max(1.4826 * mad, 0.05 * abs(med), 0.05)
    return abs(value - med) / scale


def analyze_reading(db: Session, device: Device, r: SensorReading) -> list[str]:
    """Run all real-time checks for one reading. Creates alerts/recommendations,
    sets the reading's anomaly fields and returns the list of findings."""
    findings: list[tuple[str, float]] = []  # (reason, weight)
    did = device.device_id

    def alert(sev, cat, title, msg, action="", weight=1.0):
        raise_alert(db, device_id=did, severity=sev, category=cat, title=title, message=msg,
                    recommended_action=action)
        findings.append((title, weight))

    # Security checks first: do not feed a quarantining reading into condition analytics.
    # Physical tamper
    if r.tamper_flag:
        alert("critical", "security", "Physical tamper detected",
              f"{did} enclosure tamper switch triggered in {device.zone}. "
              "Device may have been opened or moved.",
              "Dispatch security to inspect the device; treat its data as untrusted.", 3)
        device.status = "quarantined"

    # Firmware integrity / compliance
    if r.firmware_version:
        fw = db.scalar(select(FirmwareVersion).where(FirmwareVersion.device_type == device.device_type,
                                                    FirmwareVersion.version == r.firmware_version))
        if fw is None or not fw.is_approved:
            alert("critical", "firmware", "Unapproved firmware",
                  f"{did} is running firmware {r.firmware_version}, which is not in the approved catalog "
                  "for this device type. Possible malicious firmware.",
                  "Quarantine device and reflash signed firmware.", 3)
            device.status = "quarantined"
        else:
            if device.current_firmware and parse_version(r.firmware_version) < parse_version(device.current_firmware):
                alert("critical", "firmware", "Firmware downgrade detected",
                      f"{did} firmware went from {device.current_firmware} to {r.firmware_version}. "
                      "Downgrades are a common way to re-introduce known vulnerabilities.",
                      "Verify change ticket; reflash latest signed firmware.", 2.5)
            if fw.is_vulnerable:
                latest = db.scalar(select(FirmwareVersion.version).where(
                    FirmwareVersion.device_type == device.device_type, FirmwareVersion.is_latest))
                alert("warning", "firmware", "Vulnerable firmware",
                      f"{did} runs {r.firmware_version} affected by {fw.cve_ids or 'known vulnerabilities'}.",
                      f"Update to {latest or 'latest'} firmware.", 0)  # compliance issue, not a data anomaly
                recommend_maintenance(db, device_id=did, priority="high",
                                      action=f"Update firmware to {latest or 'latest'}",
                                      reason=f"{r.firmware_version} affected by {fw.cve_ids}.")
        device.current_firmware = r.firmware_version

    if device.status == "quarantined":
        r.trusted = False
        r.anomaly_score = round(sum(w for _, w in findings), 2)
        r.anomaly_flag = True
        r.anomaly_reasons = "; ".join(f for f, _ in findings) or "Quarantined device"
        return [f for f, _ in findings]

    # 1. Physically impossible values -> sensor fault or data injection
    impossible = []
    if r.humidity_pct is not None and not (0 <= r.humidity_pct <= 100):
        impossible.append(f"humidity {r.humidity_pct}%")
    if r.temperature_c is not None and not (-40 <= r.temperature_c <= 85):
        impossible.append(f"temperature {r.temperature_c}°C")
    if r.battery_pct is not None and not (0 <= r.battery_pct <= 100):
        impossible.append(f"battery {r.battery_pct}%")
    if impossible:
        alert("critical", "security", "Physically impossible sensor values",
              f"{did} reported values outside the sensor's physical range ({', '.join(impossible)}). "
              "Indicates sensor failure or injected/spoofed data.",
              "Inspect sensor and verify data path integrity.", 3)

    # 2. Safe operating envelope (environmental)
    if r.temperature_c is not None and -40 <= r.temperature_c <= 85:
        if r.temperature_c > device.temp_max or r.temperature_c < device.temp_min:
            delta = max(r.temperature_c - device.temp_max, device.temp_min - r.temperature_c)
            sev = "critical" if delta > 3 else "warning"
            alert(sev, "environmental", "Temperature out of range",
                  f"{did} in {device.zone}: {r.temperature_c:.1f}°C (allowed {device.temp_min}-{device.temp_max}°C).",
                  "Check HVAC / refrigeration unit and stored goods.", 2 if sev == "critical" else 1)
    if r.humidity_pct is not None and 0 <= r.humidity_pct <= 100:
        if r.humidity_pct > device.hum_max or r.humidity_pct < device.hum_min:
            alert("warning", "environmental", "Humidity out of range",
                  f"{did} in {device.zone}: {r.humidity_pct:.1f}%RH (allowed {device.hum_min}-{device.hum_max}%).",
                  "Check dehumidifier/ventilation and door seals.")

    # 3. Statistical anomaly (robust z-score against the device's own recent baseline)
    history = db.scalars(select(SensorReading).where(SensorReading.device_id == did, SensorReading.id != r.id, SensorReading.trusted.is_(True))
                         .order_by(SensorReading.recorded_at.desc()).limit(60)).all()
    if len(history) >= 15:
        for m in STAT_METRICS:
            val = getattr(r, m)
            past = [getattr(h, m) for h in history if getattr(h, m) is not None]
            if val is None or len(past) < 15:
                continue
            z = _robust_z(val, past)
            if z > 6:
                findings.append((f"Statistical outlier on {m} (z={z:.1f})", min(z / 6, 3)))
        if findings and any(f[0].startswith("Statistical") for f in findings):
            outliers = [f[0] for f in findings if f[0].startswith("Statistical")]
            raise_alert(db, device_id=did, severity="warning", category="anomaly",
                        title="Statistical anomaly detected",
                        message=f"{did}: " + "; ".join(outliers),
                        recommended_action="Correlate with other sensors in the zone; check for sensor drift.")

    # 4. Rate of change (sudden jump) vs previous reading
    if history and r.temperature_c is not None and history[0].temperature_c is not None:
        prev = history[0]
        dt_min = max((r.recorded_at - prev.recorded_at).total_seconds() / 60, 0.1)
        jump = abs(r.temperature_c - prev.temperature_c)
        if jump > 4 and jump / dt_min > 2:
            alert("warning", "anomaly", "Sudden temperature jump",
                  f"{did}: temperature changed {jump:.1f}°C in {dt_min:.1f} min "
                  "(door left open, equipment failure or spoofed reading).", weight=1.5)

    # 5. Flat-line detection (stuck sensor / replayed constant data)
    recent = [r] + list(history[:11])
    if len(recent) == 12 and all(x.temperature_c is not None for x in recent):
        if len({(x.temperature_c, x.humidity_pct) for x in recent}) == 1:
            alert("warning", "security", "Flat-lined sensor data",
                  f"{did} has reported identical temperature/humidity for 12 consecutive readings. "
                  "Possible stuck ADC, frozen firmware or spoofed data stream.",
                  "Power-cycle the device and verify readings with a reference instrument.", 2)

    # 6. Power / electronics
    if r.battery_pct is not None and 0 <= r.battery_pct <= 100:
        if r.battery_pct < 10:
            alert("critical", "power", "Battery critically low",
                  f"{did} battery at {r.battery_pct:.0f}% ({r.battery_voltage_v or '?'} V). Device will drop offline soon.",
                  "Replace battery immediately.", 0.5)
            recommend_maintenance(db, device_id=did, priority="urgent", action="Replace battery",
                                  reason=f"Battery at {r.battery_pct:.0f}%.")
        elif r.battery_pct < 20:
            alert("warning", "power", "Battery low", f"{did} battery at {r.battery_pct:.0f}%.",
                  "Schedule battery replacement.", 0.5)
            recommend_maintenance(db, device_id=did, priority="medium", action="Replace battery",
                                  reason=f"Battery at {r.battery_pct:.0f}%, below 20% threshold.")
    nominal = NOMINAL_SUPPLY_V.get(device.device_type)
    if nominal and r.supply_voltage_v is not None:
        dev_pct = (r.supply_voltage_v - nominal) / nominal
        if abs(dev_pct) > SUPPLY_TOLERANCE:
            kind = "over-voltage / surge" if dev_pct > 0 else "under-voltage / brown-out"
            alert("critical" if abs(dev_pct) > 0.2 else "warning", "power", f"Supply {kind}",
                  f"{did}: supply rail {r.supply_voltage_v:.2f} V vs nominal {nominal} V ({dev_pct:+.0%}).",
                  "Check power supply unit, wiring and surge protection.")
    if r.internal_temp_c is not None and r.internal_temp_c > 70:
        alert("warning", "equipment", "Electronics overheating",
              f"{did} board temperature {r.internal_temp_c:.0f}°C (>70°C). Risk of component degradation.",
              "Check enclosure ventilation and heat sinking.")

    # 7. Equipment health (vibration, ISO 10816 style limits)
    if r.vibration_mm_s is not None:
        if r.vibration_mm_s > device.vibration_max:
            alert("critical", "equipment", "Excessive vibration",
                  f"{did}: vibration {r.vibration_mm_s:.1f} mm/s exceeds limit {device.vibration_max} mm/s. "
                  "Likely bearing wear, imbalance or misalignment.",
                  "Stop equipment and inspect bearings/alignment.", 2)
            recommend_maintenance(db, device_id=did, priority="high",
                                  action="Inspect motor bearings and alignment",
                                  reason=f"Vibration {r.vibration_mm_s:.1f} mm/s above limit.")
        elif r.vibration_mm_s > 0.7 * device.vibration_max:
            recommend_maintenance(db, device_id=did, priority="medium",
                                  action="Schedule vibration analysis",
                                  reason=f"Vibration {r.vibration_mm_s:.1f} mm/s approaching limit.")
    if r.error_code:
        alert("warning", "equipment", "Device self-test error",
              f"{did} reported hardware error code {r.error_code}.", "Run device diagnostics.")

    # 8. Connectivity
    if r.rssi_dbm is not None and r.rssi_dbm < -90:
        alert("info", "connectivity", "Weak radio signal",
              f"{did} RSSI {r.rssi_dbm:.0f} dBm. Packet loss likely.",
              "Reposition gateway/antenna or add a repeater.", 0.3)

    score = sum(w for _, w in findings)
    r.anomaly_score = round(score, 2)
    r.anomaly_flag = score >= 1.0
    r.anomaly_reasons = "; ".join(f for f, _ in findings)
    return [f for f, _ in findings]


# --------------------------------------------------------------------------- health
def set_status(db: Session, device: Device, status: str) -> None:
    """Change the status, but never overwrite a quarantine. The check is part of the UPDATE because a
    person may approve a quarantine while a message from the same device is being processed."""
    if device.status in (status, "quarantined"):
        return
    changed = db.execute(update(Device).where(Device.id == device.id, Device.status != "quarantined")
                         .values(status=status).execution_options(synchronize_session=False)).rowcount
    set_committed_value(device, "status", status if changed else "quarantined")


def compute_health(db: Session, device: Device) -> float:
    did = device.device_id
    score = 100.0
    readings = db.scalars(select(SensorReading).where(SensorReading.device_id == did, SensorReading.trusted.is_(True))
                          .order_by(SensorReading.recorded_at.desc()).limit(50)).all()
    if readings:
        last = readings[0]
        if last.battery_pct is not None:
            score -= max(0.0, (30 - last.battery_pct)) * 0.8  # up to -24
        anomaly_rate = sum(1 for x in readings if x.anomaly_flag) / len(readings)
        score -= anomaly_rate * 40
    open_alerts = db.execute(select(Alert.severity, func.count()).where(
        Alert.device_id == did, Alert.status == "open").group_by(Alert.severity)).all()
    counts = dict(open_alerts)
    score -= min(counts.get("critical", 0) * 12, 36) + min(counts.get("warning", 0) * 4, 16)
    hour_ago = utcnow() - timedelta(hours=1)
    fails = db.scalar(select(func.count()).select_from(AuthEvent).where(
        AuthEvent.device_id == did, AuthEvent.success.is_(False), AuthEvent.timestamp >= hour_ago)) or 0
    score -= min(fails * 2, 15)
    if device.status == "offline":
        score -= 30
    if device.status == "quarantined":
        score -= 25
    return round(max(0.0, min(100.0, score)), 1)


def refresh_device_states(db: Session) -> list[str]:
    """Mark silent devices offline, refresh health scores. Returns ids that just went offline.
    A quarantined device keeps that status (it is still untrusted) but its silence is reported too."""
    now = utcnow()
    went_offline = []
    for d in db.scalars(select(Device)).all():
        silent = d.last_seen and (now - d.last_seen).total_seconds() > config.OFFLINE_AFTER_SECONDS
        if silent and d.status == "quarantined":  # report once per silence, also after someone closed it
            silent = not db.scalar(select(Alert.id).where(
                Alert.device_id == d.device_id, Alert.title == OFFLINE_TITLE,
                Alert.updated_at >= d.last_seen).limit(1))
        if silent and d.status != "offline":
            set_status(db, d, "offline")
            went_offline.append(d.device_id)
            raise_alert(db, device_id=d.device_id, severity="warning", category="connectivity",
                        title=OFFLINE_TITLE,
                        message=f"No telemetry from {d.device_id} for over {config.OFFLINE_AFTER_SECONDS}s.",
                        recommended_action="Check power, battery and network link.", dedupe_minutes=60)
        d.health_score = compute_health(db, d)
    return went_offline


def device_is_back(db: Session, device_id: str) -> None:
    """The device sent valid data again: its "Device offline" alert no longer applies."""
    db.execute(update(Alert).where(
        Alert.device_id == device_id, Alert.title == OFFLINE_TITLE, Alert.status != "resolved",
    ).values(status="resolved", updated_at=utcnow()).execution_options(synchronize_session=False))


def resolve_stale_alerts(db: Session) -> int:
    """Close warnings that stopped recurring, so old noise does not bury current problems."""
    if config.ALERT_AUTO_RESOLVE_HOURS <= 0:
        return 0
    return db.execute(update(Alert).where(
        Alert.status == "open", Alert.severity != "critical", Alert.category.not_in(("security", "firmware")),
        Alert.updated_at < utcnow() - timedelta(hours=config.ALERT_AUTO_RESOLVE_HOURS),
    ).values(status="resolved").execution_options(synchronize_session=False)).rowcount


def purge_old_data(db: Session) -> int:
    """Data retention: delete old readings, auth events and agent runs (alerts are kept)."""
    if config.DATA_RETENTION_DAYS <= 0:
        return 0
    cutoff = utcnow() - timedelta(days=config.DATA_RETENTION_DAYS)
    return sum(db.execute(delete(model).where(column < cutoff)).rowcount for model, column in (
        (SensorReading, SensorReading.recorded_at), (AuthEvent, AuthEvent.timestamp),
        (AgentRun, AgentRun.started_at), (ApprovalRequest, ApprovalRequest.decided_at)))  # waiting ones have no date


# --------------------------------------------------------------------------- reports for agents
def _since(minutes: int):
    return utcnow() - timedelta(minutes=minutes)


def fleet_overview(db: Session) -> dict:
    devices = db.scalars(select(Device).order_by(Device.device_id)).all()
    open_alerts = db.execute(select(Alert.severity, func.count()).where(Alert.status == "open")
                             .group_by(Alert.severity)).all()
    return {
        "device_count": len(devices),
        "status_breakdown": dict(Counter(d.status for d in devices)),
        "average_health": round(sum(d.health_score for d in devices) / len(devices), 1) if devices else None,
        "open_alerts_by_severity": dict(open_alerts),
        "devices": [{"device_id": d.device_id, "type": d.device_type, "zone": d.zone, "status": d.status,
                     "health": d.health_score, "firmware": d.current_firmware,
                     "last_seen": d.last_seen.isoformat() if d.last_seen else None} for d in devices],
    }


def device_report(db: Session, device_id: str) -> dict:
    d = db.scalar(select(Device).where(Device.device_id == device_id))
    if not d:
        return {"error": f"unknown device {device_id}"}
    readings = db.scalars(select(SensorReading).where(SensorReading.device_id == device_id, SensorReading.trusted.is_(True))
                          .order_by(SensorReading.recorded_at.desc()).limit(30)).all()

    def stats(m):
        vals = [getattr(x, m) for x in readings if getattr(x, m) is not None]
        if not vals:
            return None
        return {"last": vals[0], "min": round(min(vals), 2), "max": round(max(vals), 2),
                "mean": round(statistics.fmean(vals), 2)}

    alerts = db.scalars(select(Alert).where(Alert.device_id == device_id, Alert.status != "resolved")
                        .order_by(Alert.updated_at.desc()).limit(10)).all()
    return {
        "device_id": d.device_id, "name": d.name, "type": d.device_type, "zone": d.zone, "status": d.status,
        "health": d.health_score, "firmware": d.current_firmware,
        "envelope": {"temp": [d.temp_min, d.temp_max], "humidity": [d.hum_min, d.hum_max],
                     "vibration_max": d.vibration_max},
        "auth_state": d.auth.auth_state if d.auth else None,
        "recent_metrics": {m: stats(m) for m in ("temperature_c", "humidity_pct", "battery_pct",
                                                 "supply_voltage_v", "vibration_mm_s", "rssi_dbm",
                                                 "internal_temp_c")},
        "anomalous_readings_last_30": sum(1 for x in readings if x.anomaly_flag),
        "open_alerts": [{"id": a.id, "severity": a.severity, "category": a.category, "title": a.title,
                         "occurrences": a.occurrences} for a in alerts],
    }


def anomaly_scan(db: Session, minutes: int = 30) -> dict:
    rows = db.scalars(select(SensorReading).where(SensorReading.recorded_at >= _since(minutes), SensorReading.trusted.is_(True),
                                                  SensorReading.anomaly_flag.is_(True))).all()
    per_device: dict[str, Counter] = defaultdict(Counter)
    for r in rows:
        for reason in filter(None, (s.strip() for s in r.anomaly_reasons.split(";"))):
            key = reason.split(" (z=")[0]
            per_device[r.device_id][key] += 1
    total = db.scalar(select(func.count()).select_from(SensorReading)
                      .where(SensorReading.recorded_at >= _since(minutes), SensorReading.trusted.is_(True))) or 0
    return {
        "window_minutes": minutes, "readings": total, "anomalous_readings": len(rows),
        "anomaly_rate": round(len(rows) / total, 3) if total else 0,
        "devices": {d: dict(c.most_common(5)) for d, c in sorted(per_device.items(),
                                                                 key=lambda kv: -sum(kv[1].values()))},
    }


def security_report(db: Session, minutes: int = 60) -> dict:
    events = db.scalars(select(AuthEvent).where(AuthEvent.timestamp >= _since(minutes),
                                                AuthEvent.success.is_(False))).all()
    by_device: dict[str, Counter] = defaultdict(Counter)
    ips: dict[str, set] = defaultdict(set)
    for e in events:
        by_device[e.device_id][e.reason] += 1
        ips[e.device_id].add(e.source_ip)
    known = set(db.scalars(select(Device.device_id)).all())
    auth_rows = db.scalars(select(AuthStatus)).all()
    sec_alerts = db.scalars(select(Alert).where(Alert.category.in_(("security", "firmware")),
                                                Alert.status != "resolved")
                            .order_by(Alert.updated_at.desc()).limit(25)).all()
    # Unregistered ids are chosen by the sender: list a few, so a flood cannot crowd out real evidence.
    rogues = sorted((d for d in by_device if d not in known), key=lambda d: -sum(by_device[d].values()))
    hidden = set(rogues[MAX_ROGUES_REPORTED:])
    return {
        "window_minutes": minutes,
        "failed_auth_attempts": len(events),
        "failures_by_device": {d: dict(c) for d, c in by_device.items() if d not in hidden},
        "source_ips": {d: sorted(s)[:10] for d, s in ips.items() if d not in hidden},
        "rogue_device_count": len(rogues),
        "rogue_device_ids": sorted(set(rogues) - hidden),
        "auth_states": dict(Counter(a.auth_state for a in auth_rows)),
        "locked_or_revoked": [a.device_id for a in auth_rows if a.auth_state in ("locked", "revoked")],
        "quarantined_devices": list(db.scalars(select(Device.device_id).where(Device.status == "quarantined"))),
        "open_security_alerts": [{"id": a.id, "device_id": a.device_id, "severity": a.severity,
                                  "title": a.title, "occurrences": a.occurrences} for a in sec_alerts],
    }


def firmware_compliance(db: Session) -> dict:
    catalog = db.scalars(select(FirmwareVersion)).all()
    lookup = {(f.device_type, f.version): f for f in catalog}
    latest = {f.device_type: f.version for f in catalog if f.is_latest}
    out = []
    for d in db.scalars(select(Device)).all():
        fw = lookup.get((d.device_type, d.current_firmware))
        state = ("unknown" if not d.current_firmware else "unapproved" if not fw or not fw.is_approved
                 else "vulnerable" if fw.is_vulnerable else "outdated" if latest.get(d.device_type) != d.current_firmware
                 else "compliant")
        out.append({"device_id": d.device_id, "type": d.device_type, "version": d.current_firmware,
                    "latest": latest.get(d.device_type), "state": state,
                    "cves": fw.cve_ids if fw else ""})
    return {"summary": dict(Counter(x["state"] for x in out)), "devices": out}


def _slope_per_hour(points: Iterable[tuple]) -> float | None:
    pts = [(t.timestamp() / 3600, v) for t, v in points if v is not None]
    if len(pts) < 5:
        return None
    mx = statistics.fmean(p[0] for p in pts)
    my = statistics.fmean(p[1] for p in pts)
    den = sum((p[0] - mx) ** 2 for p in pts)
    return sum((p[0] - mx) * (p[1] - my) for p in pts) / den if den else None


def maintenance_forecast(db: Session) -> dict:
    """Predictive maintenance: battery depletion ETA and vibration trend per device."""
    out = []
    for d in db.scalars(select(Device)).all():
        rs = db.scalars(select(SensorReading).where(SensorReading.device_id == d.device_id, SensorReading.trusted.is_(True))
                        .order_by(SensorReading.recorded_at.desc()).limit(120)).all()
        if not rs:
            continue
        item = {"device_id": d.device_id, "type": d.device_type}
        bat = _slope_per_hour((x.recorded_at, x.battery_pct) for x in rs)
        if bat is not None and rs[0].battery_pct is not None:
            item["battery_pct"] = rs[0].battery_pct
            item["battery_drain_pct_per_hour"] = round(-bat, 2)
            if bat < -0.01:
                item["hours_until_10pct"] = round(max(rs[0].battery_pct - 10, 0) / -bat, 1)
        vib = _slope_per_hour((x.recorded_at, x.vibration_mm_s) for x in rs)
        if vib is not None and rs[0].vibration_mm_s is not None:
            item["vibration_mm_s"] = rs[0].vibration_mm_s
            item["vibration_trend_per_hour"] = round(vib, 3)
        pending = db.scalars(select(MaintenanceRecommendation).where(
            MaintenanceRecommendation.device_id == d.device_id,
            MaintenanceRecommendation.status.in_(("pending", "scheduled")))).all()
        item["pending_recommendations"] = [p.action for p in pending]
        out.append(item)
    return {"devices": out}
