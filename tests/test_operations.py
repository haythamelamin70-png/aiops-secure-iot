"""Operator workflow and hardening tests: quarantine release, revocation, lockout, recommendations,
protected reads, malformed requests, retention and the run budget shared across threads."""
from __future__ import annotations

import json
import os
import secrets
import tempfile
import threading
import time
from datetime import timedelta

os.environ.setdefault("DATABASE_URL", f"sqlite:///{tempfile.mkdtemp()}/test.db".replace("\\", "/"))
os.environ["ADMIN_TOKEN"] = "test-admin"
os.environ["AGENT_MODE"] = "rules"
os.environ["AGENT_INTERVAL_SECONDS"] = "0"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

from backend import api_guardrails, config, detection, security  # noqa: E402
from backend.agents import guardrails as G  # noqa: E402
from backend.agents import runner, tools  # noqa: E402
from backend.database import session_scope  # noqa: E402
from backend.main import _thin, app  # noqa: E402
from backend.models import (  # noqa: E402
    AgentRun, Alert, AuthStatus, MaintenanceRecommendation, SensorReading, utcnow,
)

ADMIN = {"X-Admin-Token": "test-admin"}


@pytest.fixture(scope="module")
def client():
    # raise_server_exceptions=False: an unhandled error shows up as a 500, as it would in production
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture(autouse=True)
def _fresh_limits():
    api_guardrails.limiter.reset()
    api_guardrails.admin_failures.reset()
    G.end_run()
    yield
    G.end_run()
    api_guardrails.limiter.reset()
    api_guardrails.admin_failures.reset()


def _register(client, device_id):
    return client.post("/api/v1/devices/register", json={"device_id": device_id}, headers=ADMIN).json()


def _send(client, creds, payload, **override):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    ts, nonce = str(int(time.time())), override.pop("nonce", secrets.token_hex(12))
    headers = {"X-Device-Id": creds["device_id"], "X-API-Key": creds["api_key"], "X-Timestamp": ts,
               "X-Nonce": nonce, "X-Signature": security.sign(creds["signing_secret"], ts, nonce, body),
               "Content-Type": "application/json", **override}
    return client.post("/api/v1/telemetry", content=body, headers=headers)


def _status(client, device_id):
    return next(d for d in client.get("/api/devices").json() if d["device_id"] == device_id)


# --------------------------------------------------------------------------- agents
def test_run_budget_is_shared_across_threads(client, monkeypatch):
    """CrewAI runs every agent in its own worker thread; the limits must hold for the whole run."""
    monkeypatch.setattr(config, "AGENT_MAX_ALERTS", 3)
    G.start_run()
    results = []
    threads = [threading.Thread(target=lambda i=i: results.append(
        tools.create_alert("FLEET", "info", "anomaly", f"Thread budget {i}", "m", "a", "test"))) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(r.startswith("Alert #") for r in results) == 3
    assert len(G.end_run()) == 8  # every decision reaches the audit trail


def test_failed_run_is_recorded(client, monkeypatch):
    def broken():
        raise RuntimeError("boom")
    monkeypatch.setattr(config, "AGENT_MODE", "auto")
    monkeypatch.setattr(runner, "resolve_mode", lambda: ("crewai", "test"))
    monkeypatch.setattr(runner, "run_crewai", broken)
    monkeypatch.setattr(runner, "run_rule_crew", broken)
    run_id = runner.run_agents("test")
    with session_scope() as db:
        run = db.get(AgentRun, run_id)
        assert run.status == "failed" and "Fallback also failed" in run.error


def test_fallback_shares_the_budget_and_masks_the_provider_error(client, monkeypatch, caplog):
    key = "sk-ant-api03-placeholder-for-test-only"

    def broken_crewai():
        assert G.consume("alerts", "CrewAI alert") is None
        raise RuntimeError(f"Provider error for {key}")

    def fallback():
        rejection = G.consume("alerts", "fallback alert")
        assert rejection and "budget" in rejection
        return {"risk_level": "low", "summary": f"Fallback report mentions {key}"}

    monkeypatch.setattr(config, "AGENT_MAX_ALERTS", 1)
    monkeypatch.setattr(config, "AGENT_MODE", "auto")
    monkeypatch.setattr(runner, "resolve_mode", lambda: ("crewai", "test"))
    monkeypatch.setattr(runner, "run_crewai", broken_crewai)
    monkeypatch.setattr(runner, "run_rule_crew", fallback)
    response = client.post("/api/agents/run", headers=ADMIN)
    assert response.status_code == 200
    run = response.json()
    assert (run["status"], run["mode"]) == ("completed", "rules")
    events = run["report"]["guardrail_events"]
    assert [(event["action"], event["allowed"]) for event in events] == [("alerts", True), ("alerts", False)]
    assert key not in response.text and key not in caplog.text
    assert "[secret removed]" in run["summary"] and "[secret removed]" in run["error"]


def test_interrupted_runs_are_closed(client):
    with session_scope() as db:
        run = AgentRun(mode="rules", trigger="test", status="running")
        db.add(run)
        db.flush()
        run_id = run.id
    assert runner.close_interrupted_runs() >= 1
    with session_scope() as db:
        assert db.get(AgentRun, run_id).status == "failed"


# --------------------------------------------------------------------------- operator workflow
def _approve_quarantine(client, device_id):
    assert "sent for human approval" in tools.quarantine_device(device_id, "impersonation", "test")
    req = next(r for r in client.get("/api/approvals").json() if r["device_id"] == device_id)
    assert client.post(f"/api/approvals/{req['id']}/approve", headers=ADMIN).status_code == 200
    assert _status(client, device_id)["status"] == "quarantined"


def test_impersonation_quarantine_and_release(client):
    creds = _register(client, "ENV-A01")
    assert _send(client, creds, {"device_id": "ENV-B01"}).json()["reason"] == "identity_mismatch"
    _approve_quarantine(client, "ENV-A01")

    assert client.post("/api/v1/devices/ENV-A01/release").status_code == 401
    assert client.post("/api/v1/devices/ENV-A01/release", headers=ADMIN).status_code == 200
    assert _status(client, "ENV-A01")["status"] != "quarantined"
    assert client.post("/api/v1/devices/ENV-A01/release", headers=ADMIN).status_code == 409
    # the evidence a human already reviewed cannot quarantine it again, new evidence can
    assert "no evidence" in tools.quarantine_device("ENV-A01", "again", "test")
    _send(client, creds, {"device_id": "ENV-B01"})
    _approve_quarantine(client, "ENV-A01")


def test_revoked_device_is_rejected(client):
    creds = _register(client, "PWR-E01")
    assert _send(client, creds, {"device_id": "PWR-E01"}).status_code == 200
    client.post("/api/v1/devices/PWR-E01/revoke", headers=ADMIN)
    assert _send(client, creds, {"device_id": "PWR-E01"}).json()["reason"] == "revoked"


def test_lockout_after_repeated_failures(client):
    creds = _register(client, "PWR-E02")
    for _ in range(config.LOCKOUT_THRESHOLD):
        assert _send(client, creds, {"device_id": "PWR-E02"}, **{"X-API-Key": "dk_wrong"}).status_code == 401
    assert _send(client, creds, {"device_id": "PWR-E02"}).status_code == 423  # even with the right key


def test_expired_key_state(client):
    creds = _register(client, "ENV-B02")
    with session_scope() as db:
        auth = db.scalar(select(AuthStatus).where(AuthStatus.device_id == "ENV-B02"))
        auth.key_expires_at = utcnow() - timedelta(days=1)
    assert _send(client, creds, {"device_id": "ENV-B02"}).json()["reason"] == "key_expired"
    assert _status(client, "ENV-B02")["auth_state"] == "expired"


def test_recommendation_lifecycle(client):
    def recommend(priority):
        with session_scope() as db:
            detection.recommend_maintenance(db, device_id="MTR-D01", priority=priority, action="Test lifecycle", reason=priority)

    def rows():
        with session_scope() as db:
            return [(r.id, r.priority, r.status) for r in db.scalars(select(MaintenanceRecommendation).where(
                MaintenanceRecommendation.action == "Test lifecycle"))]
    recommend("medium")
    recommend("urgent")  # same action, worse condition: escalated, not duplicated
    recommend("low")
    (rec_id, priority, _), = rows()
    assert priority == "urgent"
    url = f"/api/recommendations/{rec_id}"
    assert client.post(f"{url}/done").status_code == 401
    assert client.post(f"{url}/schedule", headers=ADMIN).json()["status"] == "scheduled"
    assert rec_id in [r["id"] for r in client.get("/api/recommendations?status=pending,scheduled").json()]
    assert client.post(f"{url}/done", headers=ADMIN).json()["status"] == "done"
    assert client.post(f"{url}/explode", headers=ADMIN).status_code == 400


# --------------------------------------------------------------------------- hardening
def test_reads_can_require_the_admin_token(client, monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_AUTH_FOR_READS", True)
    for path in ("summary", "devices", "devices/ENV-A01", "readings", "timeseries", "alerts",
                 "recommendations", "approvals", "firmware", "auth", "agents/runs"):
        assert client.get(f"/api/{path}").status_code == 401, path
        assert client.get(f"/api/{path}", headers=ADMIN).status_code == 200, path
    assert client.get("/api/health").status_code == 200


def test_malformed_requests_never_cause_a_500(client):
    creds = _register(client, "CLD-C02")
    ok = {"device_id": "CLD-C02"}
    assert _send(client, creds, ok, nonce="n" * 65).json()["reason"] == "bad_nonce"
    assert _send(client, creds, ok, **{"X-Signature": "é".encode("latin-1")}).json()["reason"] == "bad_signature"
    assert _send(client, creds, b'{"device_id": "\xff\xfe"}').status_code == 422
    assert _send(client, creds, b"[" * 5000).status_code == 422
    assert client.post("/api/agents/run", headers={"X-Admin-Token": "é".encode("latin-1")}).status_code == 401
    long_name = {"device_id": "NEW-1", "name": "x" * 500}
    assert client.post("/api/v1/devices/register", json=long_name, headers=ADMIN).status_code == 422


def test_nonce_race_is_a_replay(client, monkeypatch):
    """Two copies arriving together both pass the lookup; the primary key must stop the second one."""
    creds = _register(client, "CLD-C03")
    nonce = secrets.token_hex(12)
    assert _send(client, creds, {"device_id": "CLD-C03"}, nonce=nonce).status_code == 200
    real_get = security.Session.get
    monkeypatch.setattr(security.Session, "get",
                        lambda self, model, *a, **k: None if model is security.SeenNonce else real_get(self, model, *a, **k))
    r = _send(client, creds, {"device_id": "CLD-C03"}, nonce=nonce)
    assert r.status_code == 401 and r.json()["reason"] == "replayed_nonce"


def test_only_stale_operational_warnings_auto_resolve(client):
    old = utcnow() - timedelta(hours=25)
    cases = {"stale": ("warning", "anomaly", old), "fresh": ("warning", "anomaly", utcnow()),
             "critical": ("critical", "power", old), "security": ("warning", "security", old)}
    with session_scope() as db:
        for title, (sev, cat, at) in cases.items():
            db.add(Alert(title=f"Hygiene {title}", severity=sev, category=cat, message="m", updated_at=at))
    with session_scope() as db:
        detection.resolve_stale_alerts(db)
    with session_scope() as db:
        state = {a.title.split()[1]: a.status for a in db.scalars(select(Alert).where(Alert.title.like("Hygiene %")))}
    assert state == {"stale": "resolved", "fresh": "open", "critical": "open", "security": "open"}


def test_retention(client, monkeypatch):
    with session_scope() as db:
        db.add(SensorReading(device_id="ENV-A02", recorded_at=utcnow() - timedelta(days=40), temperature_c=1.0))
    with session_scope() as db:
        assert detection.purge_old_data(db) == 0  # off by default
    monkeypatch.setattr(config, "DATA_RETENTION_DAYS", 30)
    with session_scope() as db:
        assert detection.purge_old_data(db) == 1


def test_chart_thinning_keeps_anomalies_and_last_point():
    pts = [[i, i, i == 777] for i in range(1000)]
    out = _thin(pts, 100)
    assert len(out) <= 101 and [777, 777, True] in out and out[-1] == pts[-1]
