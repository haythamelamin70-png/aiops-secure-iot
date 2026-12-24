"""End-to-end API tests: provisioning, signed telemetry, attack rejection, agents, dashboard.

Runs against a throw-away SQLite database (or DATABASE_URL if set, e.g. PostgreSQL in CI)
with the rule-based agents, so no LLM key is needed.
"""
from __future__ import annotations

import json
import os
import secrets
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event

os.environ.setdefault("DATABASE_URL", f"sqlite:///{tempfile.mkdtemp()}/test.db".replace("\\", "/"))
os.environ["ADMIN_TOKEN"] = "test-admin"
os.environ["AGENT_MODE"] = "rules"
os.environ["AGENT_INTERVAL_SECONDS"] = "0"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from backend import config  # noqa: E402
from backend.agents import runner  # noqa: E402
from backend.main import app  # noqa: E402
from backend.security import sign  # noqa: E402

ADMIN = {"X-Admin-Token": "test-admin"}


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _send(client, creds, payload, *, nonce=None, tamper=False, api_key=None):
    body = json.dumps(payload).encode()
    ts, nonce = str(int(time.time())), nonce or secrets.token_hex(12)
    sig = sign(creds["signing_secret"], ts, nonce, body)
    if tamper:
        body = body.replace(b'"temperature_c": 4', b'"temperature_c": 9')
    headers = {"X-Device-Id": creds["device_id"], "X-API-Key": api_key or creds["api_key"],
               "X-Timestamp": ts, "X-Nonce": nonce, "X-Signature": sig, "Content-Type": "application/json"}
    return client.post("/api/v1/telemetry", content=body, headers=headers)


def _reading(device_id, **kw):
    base = {"device_id": device_id, "temperature_c": 4.5, "humidity_pct": 75.0, "battery_pct": 90.0,
            "battery_voltage_v": 3.9, "supply_voltage_v": 24.0, "current_a": 0.2, "vibration_mm_s": 0.5,
            "rssi_dbm": -60, "internal_temp_c": 30.0, "firmware_version": "1.9.0"}
    base.update(kw)
    return base


def test_health_and_dashboard(client):
    assert client.get("/api/health").status_code == 200
    r = client.get("/")
    assert r.status_code == 200 and "<html" in r.text.lower()


def test_seeded_tables(client):
    devices = client.get("/api/devices").json()
    assert len(devices) >= 12
    assert client.get("/api/firmware").status_code == 200


def test_admin_required(client):
    assert client.post("/api/v1/devices/register", json={"device_id": "CLD-C01"}).status_code == 401


def test_signed_telemetry_and_attacks(client):
    creds = client.post("/api/v1/devices/register", json={"device_id": "CLD-C01"}, headers=ADMIN).json()
    ok = _send(client, creds, _reading("CLD-C01"))
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "accepted"

    # Replay: same nonce twice is rejected.
    nonce = secrets.token_hex(12)
    assert _send(client, creds, _reading("CLD-C01"), nonce=nonce).status_code == 200
    assert _send(client, creds, _reading("CLD-C01"), nonce=nonce).json()["reason"] == "replayed_nonce"

    # Tampered body fails the HMAC check.
    assert _send(client, creds, _reading("CLD-C01"), tamper=True).json()["reason"] == "bad_signature"

    # Wrong API key.
    assert _send(client, creds, _reading("CLD-C01"), api_key="dk_wrong").status_code == 401

    # Out-of-range reading is flagged as an anomaly.
    hot = _send(client, creds, _reading("CLD-C01", temperature_c=19.0)).json()
    assert hot["anomaly"] is True

    alerts = client.get("/api/alerts").json()
    assert any(a["category"] == "security" for a in alerts)


def test_agents_run_and_report(client):
    run = client.post("/api/agents/run", headers=ADMIN).json()
    report = run["report"]
    for key in ("risk_level", "summary", "health_findings", "anomaly_findings",
                "security_findings", "maintenance_findings", "actions"):
        assert key in report
    assert run["status"] != "failed", run.get("error")
    assert client.get("/api/agents/runs?limit=1").json()[0]["id"] == run["id"]
    assert isinstance(client.get("/api/recommendations").json(), list)


def test_background_agent_run_reuses_the_same_slot_and_read_policy(client, monkeypatch):
    started, resume = Event(), Event()
    run_crew = runner.run_rule_crew

    def paused_crew():
        started.set()
        assert resume.wait(timeout=10)
        return run_crew()

    monkeypatch.setattr(runner, "run_rule_crew", paused_crew)
    monkeypatch.setattr(config, "REQUIRE_AUTH_FOR_READS", True)
    with ThreadPoolExecutor() as executor:
        response = executor.submit(client.post, "/api/agents/run?wait=false", headers=ADMIN)
        try:
            assert started.wait(timeout=10)
            current = client.get("/api/agents/runs?limit=1", headers=ADMIN).json()[0]
            path = f"/api/agents/runs/{current['id']}"
            assert client.get(path).status_code == 401
            assert client.get(path, headers=ADMIN).json()["status"] == "running"
            assert client.post("/api/agents/run?wait=false", headers=ADMIN).status_code == 409
            assert client.post("/api/agents/run", headers=ADMIN).status_code == 409
        finally:
            resume.set()
        accepted = response.result(timeout=10)

    assert accepted.status_code == 202
    assert accepted.headers["Location"] == accepted.json()["status_url"] == path
    finished = client.get(path, headers=ADMIN).json()
    assert finished["status"] == "completed", finished["error"]
    assert finished["report"]["summary"]
    assert client.get("/api/agents/runs/2147483647", headers=ADMIN).status_code == 404
