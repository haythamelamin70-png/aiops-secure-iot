"""Human in the loop: an agent's quarantine waits for a person. Also the report grounding and
secret-masking guardrails that came with it."""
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
from sqlalchemy import delete, select  # noqa: E402

from backend import api_guardrails, approvals, config, detection, security  # noqa: E402
from backend.agents import guardrails as G  # noqa: E402
from backend.agents import tools  # noqa: E402
from backend.database import session_scope  # noqa: E402
from backend.main import app  # noqa: E402
from backend.models import Alert, ApprovalRequest, AuthEvent, Device, utcnow  # noqa: E402

ADMIN = {"X-Admin-Token": "test-admin"}
DEVICE = "MTR-D01"


@pytest.fixture(scope="module")
def client():
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture(autouse=True)
def _clean(client):
    """Every test starts with a trusted device, no requests and no earlier evidence."""
    api_guardrails.limiter.reset()
    api_guardrails.admin_failures.reset()
    G.start_run()
    with session_scope() as db:
        db.execute(delete(ApprovalRequest))
        db.execute(delete(AuthEvent).where(AuthEvent.device_id == DEVICE))
        db.execute(delete(Alert).where(Alert.device_id == DEVICE))
        db.scalar(select(Device).where(Device.device_id == DEVICE)).status = "online"
    yield
    G.end_run()


def _attack(client):
    """A message with a forged signature: real evidence, recorded by the gateway."""
    creds = client.post("/api/v1/devices/register", json={"device_id": DEVICE}, headers=ADMIN).json()
    body, ts, nonce = json.dumps({"device_id": DEVICE}).encode(), str(int(time.time())), secrets.token_hex(12)
    r = client.post("/api/v1/telemetry", content=body, headers={
        "X-Device-Id": DEVICE, "X-API-Key": creds["api_key"], "X-Timestamp": ts, "X-Nonce": nonce,
        "X-Signature": security.sign("0" * 64, ts, nonce, body), "Content-Type": "application/json"})
    assert r.json()["reason"] == "bad_signature"


def _ask() -> str:
    return tools.quarantine_device(DEVICE, "integrity failures", "test")


def _status(client) -> str:
    return client.get(f"/api/devices/{DEVICE}").json()["status"]


def _waiting(client) -> list:
    return client.get("/api/approvals").json()


def _open_titles() -> set:
    with session_scope() as db:
        return set(db.scalars(select(Alert.title).where(Alert.device_id == DEVICE, Alert.status == "open")))


def test_agent_only_asks_and_a_person_approves(client):
    _attack(client)
    assert "NOT quarantined yet" in _ask()
    assert _status(client) != "quarantined"
    assert approvals.WAITING_TITLE in _open_titles()
    (req,) = _waiting(client)
    assert req["device_id"] == DEVICE and "bad_signature" in req["evidence"]

    url = f"/api/approvals/{req['id']}"
    assert client.post(f"{url}/approve").status_code == 401                # no token, no decision
    assert _status(client) != "quarantined"
    r = client.post(f"{url}/approve", json={"note": "checked the log"}, headers=ADMIN)
    assert r.status_code == 200 and r.json()["status"] == "approved" and r.json()["note"] == "checked the log"
    assert _status(client) == "quarantined" and not _waiting(client)
    assert approvals.WAITING_TITLE not in _open_titles() and approvals.QUARANTINED_TITLE in _open_titles()
    assert client.post(f"{url}/reject", headers=ADMIN).status_code == 409  # decided once
    assert client.post(f"/api/v1/devices/{DEVICE}/release", headers=ADMIN).status_code == 200


def test_rejected_request_changes_nothing_and_needs_new_evidence(client):
    _attack(client)
    _ask()
    (req,) = _waiting(client)
    assert client.post(f"/api/approvals/{req['id']}/reject", json={"note": "test traffic"}, headers=ADMIN).status_code == 200
    assert _status(client) != "quarantined" and approvals.WAITING_TITLE not in _open_titles()
    assert "no evidence" in _ask()       # the person has already judged that evidence
    _attack(client)
    assert "sent for human approval" in _ask()


def test_asking_again_keeps_one_request(client, monkeypatch):
    monkeypatch.setattr(config, "AGENT_MAX_QUARANTINES", 1)
    G.start_run()
    _attack(client)
    _ask()
    assert "already waits" in _ask()
    assert len(_waiting(client)) == 1


def test_unanswered_request_expires_without_effect(client):
    _attack(client)
    _ask()
    (req,) = _waiting(client)
    with session_scope() as db:
        db.get(ApprovalRequest, req["id"]).requested_at = utcnow() - timedelta(hours=config.APPROVAL_EXPIRE_HOURS + 1)
    with session_scope() as db:
        assert approvals.expire_old(db) == 1
    assert client.post(f"/api/approvals/{req['id']}/approve", headers=ADMIN).status_code == 409
    assert _status(client) != "quarantined" and approvals.WAITING_TITLE not in _open_titles()


def test_two_people_cannot_both_decide(client):
    _attack(client)
    _ask()
    (req,) = _waiting(client)
    codes = []
    threads = [threading.Thread(target=lambda d=d: codes.append(
        client.post(f"/api/approvals/{req['id']}/{d}", headers=ADMIN).status_code)) for d in ("approve", "reject")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [200, 409]


def test_bad_decisions_are_refused(client):
    assert client.post("/api/approvals/999999/approve", headers=ADMIN).status_code == 404
    assert client.post("/api/approvals/1/maybe", headers=ADMIN).status_code == 422
    assert client.post("/api/approvals/1/reject", json={"note": "x" * 501}, headers=ADMIN).status_code == 422


def test_approval_cannot_be_switched_off(client, monkeypatch):
    monkeypatch.setattr(config, "AGENT_QUARANTINE_NEEDS_APPROVAL", False)
    assert any("AGENT_QUARANTINE_NEEDS_APPROVAL" in p for p in api_guardrails.check_production_config())
    _attack(client)
    assert "sent for human approval" in _ask()
    assert _status(client) != "quarantined"
    (req,) = _waiting(client)
    assert client.post(f"/api/approvals/{req['id']}/approve", headers=ADMIN).status_code == 200
    assert _status(client) == "quarantined"


def test_repeat_request_cannot_change_reviewed_proposal(client):
    _attack(client)
    _ask()
    (before,) = _waiting(client)
    assert "already waits" in tools.quarantine_device(DEVICE, "different reason", "different agent")
    assert _waiting(client) == [before]
    assert _status(client) != "quarantined"


def test_expired_request_cannot_apply_without_housekeeping(client):
    _attack(client)
    _ask()
    (req,) = _waiting(client)
    with session_scope() as db:
        db.get(ApprovalRequest, req["id"]).requested_at = utcnow() - timedelta(hours=config.APPROVAL_EXPIRE_HOURS + 1)
    assert client.post(f"/api/approvals/{req['id']}/approve", headers=ADMIN).status_code == 409
    assert _status(client) != "quarantined"


def test_unsupported_action_never_executes(client):
    with session_scope() as db:
        r = ApprovalRequest(action="unknown", device_id=DEVICE, reason="test", evidence="test", source="test")
        db.add(r)
        db.flush()
        rid = r.id
    assert client.post(f"/api/approvals/{rid}/approve", headers=ADMIN).status_code == 409
    assert _status(client) != "quarantined"


def test_report_shows_what_is_still_waiting(client):
    _attack(client)
    run = client.post("/api/agents/run", headers=ADMIN).json()  # the rule-based security agent asks by itself
    assert f"Quarantine {DEVICE}" in run["report"]["waiting_for_approval"]
    assert _status(client) != "quarantined"


def test_retention_keeps_waiting_requests(client, monkeypatch):
    monkeypatch.setattr(config, "DATA_RETENTION_DAYS", 30)
    old = utcnow() - timedelta(days=40)
    with session_scope() as db:
        for status, decided in (("pending", None), ("rejected", old)):
            db.add(ApprovalRequest(action="quarantine", device_id=DEVICE, reason="r", evidence="e", source="test",
                                   status=status, created_at=old, decided_at=decided))
    with session_scope() as db:
        detection.purge_old_data(db)
    with session_scope() as db:
        assert db.scalars(select(ApprovalRequest.status)).all() == ["pending"]


def test_invented_devices_are_removed_from_the_report(client):
    with session_scope() as db:
        db.add(AuthEvent(device_id="ENV-X99", success=False, reason="unknown_device"))
    ids = ["CLD-C01", "CLD-C01, CLD-C02", "FLEET", "Zone C - Cold Storage", "ENV-X99", "CLD-C77", "CLD-C01,CLD-C77"]
    report = {"actions": [{"priority": "low", "device_id": i, "action": "Check it", "owner": "IT/OT"} for i in ids]}
    assert [a["device_id"] for a in G.ground_report(report)["actions"]] == ids[:5]
    assert sum(e["action"] == "report_grounding" for e in G.current().events) == 2


def test_secrets_are_masked(client):
    creds = client.post("/api/v1/devices/register", json={"device_id": DEVICE}, headers=ADMIN).json()
    text = f"key {creds['api_key']} secret {creds['signing_secret']} and sk-ant-api03-abcdefghijk."
    for out in (G.clean_text(text), G.sanitize_for_llm(text)):
        assert creds["api_key"] not in out and creds["signing_secret"] not in out and "sk-ant" not in out
        assert out.count("[secret removed]") == 3
    assert G.clean_text("CLD-C01 firmware 1.9.0") == "CLD-C01 firmware 1.9.0"


def test_releasing_a_device_closes_its_waiting_request(client):
    _attack(client)
    _ask()
    (req,) = _waiting(client)
    with session_scope() as db:  # meanwhile the rule engine quarantined the device (for example: tampering)
        db.scalar(select(Device).where(Device.device_id == DEVICE)).status = "quarantined"
    assert client.post(f"/api/v1/devices/{DEVICE}/release", headers=ADMIN).status_code == 200
    assert not _waiting(client) and approvals.WAITING_TITLE not in _open_titles()
    assert client.post(f"/api/approvals/{req['id']}/approve", headers=ADMIN).status_code == 409
    assert _status(client) != "quarantined" and "no evidence" in _ask()


def test_acknowledging_an_old_alert_is_not_new_evidence(client):
    with session_scope() as db:
        alert = detection.raise_alert(db, device_id=DEVICE, severity="critical", category="security",
                                      title="Physical tamper detected", message="m")
        db.flush()
        alert_id = alert.id
    assert G.quarantine_evidence(DEVICE)
    assert client.post(f"/api/alerts/{alert_id}/ack", headers=ADMIN).status_code == 200
    assert G.quarantine_evidence(DEVICE) is None
