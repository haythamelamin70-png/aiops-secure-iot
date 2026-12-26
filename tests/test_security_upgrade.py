"""Regression tests for the independent security review (no live cloud or Claude calls)."""
import json
import os
import secrets
import tempfile
import time
from datetime import timedelta

os.environ.setdefault("DATABASE_URL", f"sqlite:///{tempfile.mkdtemp()}/test.db".replace("\\", "/"))
os.environ["ADMIN_TOKEN"] = "test-admin"
os.environ["AGENT_MODE"] = "rules"
os.environ["AGENT_INTERVAL_SECONDS"] = "0"

import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend import api_guardrails, config, detection, security
from backend.agents import guardrails as G, tools
from backend.database import session_scope
from backend.main import app
from backend.models import Alert, AuthStatus, Device, SensorReading, utcnow
from simulator.sensor_simulator import Simulator

ADMIN = {"X-Admin-Token": "test-admin"}


@pytest.fixture
def client():
    api_guardrails.limiter.reset()
    api_guardrails.admin_failures.reset()
    G.start_run()
    with TestClient(app) as c:
        yield c
    G.end_run()


def register(client, name, kind="env_sensor"):
    response = client.post("/api/v1/devices/register",
                           json={"device_id": name, "device_type": kind}, headers=ADMIN)
    assert response.status_code == 200
    return response.json()


def send(client, creds, **data):
    body = json.dumps({"device_id": creds["device_id"], **data}).encode()
    timestamp, nonce = str(time.time()), secrets.token_hex(16)
    return client.post("/api/v1/telemetry", content=body, headers={
        "X-Device-Id": creds["device_id"], "X-API-Key": creds["api_key"],
        "X-Timestamp": timestamp, "X-Nonce": nonce,
        "X-Signature": security.sign(creds["signing_secret"], timestamp, nonce, body),
    })


def test_production_reads_are_private_even_if_opted_out(client, monkeypatch):
    monkeypatch.setattr(config, "APP_ENV", "production")
    monkeypatch.setattr(config, "REQUIRE_AUTH_FOR_READS", False)
    for endpoint in ("devices", "readings", "auth", "agents/runs"):
        assert client.get("/api/" + endpoint).status_code == 401
        assert client.get("/api/" + endpoint, headers=ADMIN).status_code == 200
    assert client.get("/api/health").status_code == 200


def test_production_requires_encryption_key(monkeypatch):
    monkeypatch.setattr(config, "APP_ENV", "production")
    monkeypatch.setattr(config, "ADMIN_TOKEN", secrets.token_hex(24))
    monkeypatch.setattr(config, "SIGNING_KEY_ENCRYPTION_KEY", "")
    with pytest.raises(RuntimeError, match="SIGNING_KEY_ENCRYPTION_KEY"):
        api_guardrails.enforce_production_config()


def test_secret_encryption_and_signed_reading(client, monkeypatch):
    monkeypatch.setattr(config, "SIGNING_KEY_ENCRYPTION_KEY", secrets.token_hex(32))
    creds = register(client, "UPG-ENC")
    with session_scope() as db:
        auth = db.scalar(select(AuthStatus).where(AuthStatus.device_id == "UPG-ENC"))
        encrypted = auth.signing_secret
        assert encrypted.startswith("enc1:")
        assert creds["signing_secret"] not in encrypted
        assert security.unprotect_signing_secret(encrypted, "UPG-ENC") == creds["signing_secret"]
        with pytest.raises(InvalidTag):
            security.unprotect_signing_secret(encrypted, "DIFFERENT")
    assert send(client, creds, temperature_c=21).status_code == 200
    # Do not leave test encryption tied to a temporary key for later shared fixtures.
    with session_scope() as db:
        db.scalar(select(AuthStatus).where(AuthStatus.device_id == "UPG-ENC")).signing_secret = creds["signing_secret"]


def test_existing_secret_migrates_without_credential_rotation(client, monkeypatch):
    creds = register(client, "UPG-MIGRATE")
    with session_scope() as db:
        original = {a.device_id: a.signing_secret for a in db.scalars(select(AuthStatus))}
    monkeypatch.setattr(config, "SIGNING_KEY_ENCRYPTION_KEY", secrets.token_hex(32))
    try:
        security.migrate_signing_secrets()
        security.migrate_signing_secrets()
        assert send(client, creds, temperature_c=21).status_code == 200
        with session_scope() as db:
            assert db.scalar(select(AuthStatus).where(AuthStatus.device_id == "UPG-MIGRATE")).signing_secret.startswith("enc1:")
    finally:
        with session_scope() as db:
            for auth in db.scalars(select(AuthStatus)):
                auth.signing_secret = original[auth.device_id]


def test_missing_and_wrong_measurements_rejected(client):
    creds = register(client, "UPG-MOTOR", "motor_monitor")
    assert send(client, creds).json()["reason"] == "missing_measurement"
    assert send(client, creds, temperature_c=21).status_code == 422
    with session_scope() as db:
        assert db.scalar(select(Device).where(Device.device_id == "UPG-MOTOR")).last_seen is None
    assert send(client, creds, vibration_mm_s=0).status_code == 200


def test_quarantined_packets_retained_but_not_used(client):
    creds = register(client, "UPG-QUAR")
    assert send(client, creds, temperature_c=21).json()["trusted"] is True
    assert send(client, creds, temperature_c=80, tamper_flag=True).json()["trusted"] is False
    assert send(client, creds, temperature_c=75).json()["trusted"] is False
    with session_scope() as db:
        rows = db.scalars(select(SensorReading).where(SensorReading.device_id == "UPG-QUAR")).all()
        assert len(rows) == 3 and sum(r.trusted for r in rows) == 1
        report = detection.device_report(db, "UPG-QUAR")
        assert report["recent_metrics"]["temperature_c"]["max"] == 21
    assert len(client.get("/api/readings?device_id=UPG-QUAR").json()) == 1
    assert len(client.get("/api/readings?device_id=UPG-QUAR&include_untrusted=true").json()) == 3
    assert client.post("/api/v1/devices/UPG-QUAR/release", headers=ADMIN).status_code == 200
    assert send(client, creds, temperature_c=21).json()["trusted"] is True
    assert len(client.get("/api/readings?device_id=UPG-QUAR").json()) == 2


def test_agent_cannot_refresh_old_gateway_evidence(client):
    register(client, "UPG-EVIDENCE")
    with session_scope() as db:
        alert = detection.raise_alert(db, device_id="UPG-EVIDENCE", severity="critical", category="security",
                                      title="Physical tamper detected", message="old event")
        alert.updated_at = utcnow() - timedelta(hours=4)
        original_id = alert.id
    assert G.quarantine_evidence("UPG-EVIDENCE") is None
    tools.create_alert("UPG-EVIDENCE", "critical", "security", "Physical tamper detected", "agent repeat", "")
    assert G.quarantine_evidence("UPG-EVIDENCE") is None
    with session_scope() as db:
        assert db.get(Alert, original_id).message == "old event"


def test_report_summary_masks_credentials():
    secret = secrets.token_hex(32)
    report, error = G.validate_report({"risk_level": "low", "summary": f"Secret must be hidden: {secret}"})
    assert not error and secret not in report["summary"] and "[secret removed]" in report["summary"]


def test_custom_fault_timing(monkeypatch):
    import random
    monkeypatch.setattr(random, "gauss", lambda mean, deviation: mean)
    sim = Simulator("http://localhost", "unused", scenarios={"bearing_wear": (1, 5), "power_surge": (1, 4)})
    motor = next(d for d in sim.devices if d.device_id == "MTR-D02")
    power = next(d for d in sim.devices if d.device_id == "PWR-E01")
    assert motor.reading(2, sim.active_scenarios(2))["vibration_mm_s"] == round(motor.vib_base + 0.12, 3)
    assert power.reading(3, sim.active_scenarios(3))["supply_voltage_v"] == 182.0


def test_old_database_schema_is_upgraded_without_losing_readings(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session
    from backend import seed
    from backend.database import Base

    old_engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    Base.metadata.create_all(old_engine)
    with Session(old_engine) as db:
        db.add(Device(device_id="OLD-Q", name="Old Q", device_type="env_sensor", zone="A", status="quarantined"))
        db.add(Device(device_id="OLD-OK", name="Old OK", device_type="env_sensor", zone="A", status="online"))
        db.flush()
        for device in ("OLD-Q", "OLD-OK"):
            db.add(SensorReading(device_id=device, recorded_at=utcnow(), temperature_c=20))
        db.commit()
    with old_engine.begin() as conn:
        conn.execute(text("ALTER TABLE sensor_readings DROP COLUMN trusted"))

    @contextmanager
    def old_session():
        with Session(old_engine) as db:
            yield db
            db.commit()

    monkeypatch.setattr(seed, "engine", old_engine)
    monkeypatch.setattr(seed, "session_scope", old_session)
    seed.init_db()
    seed.init_db()
    with old_engine.connect() as conn:
        assert dict(conn.execute(text("SELECT device_id, trusted FROM sensor_readings")).all()) == {
            "OLD-Q": 0, "OLD-OK": 1}
