"""Passive discovery is authenticated, bounded, unverified and operator-reviewed."""
import json
import os
import secrets
import tempfile
import time

os.environ.setdefault("DATABASE_URL", f"sqlite:///{tempfile.mkdtemp()}/test.db")
os.environ["ADMIN_TOKEN"] = "test-admin"
os.environ["AGENT_MODE"] = "rules"
os.environ["AGENT_INTERVAL_SECONDS"] = "0"

from fastapi.testclient import TestClient

from backend import api_guardrails, config, iot_discovery, mcp_server
from backend.main import app
from backend.security import sign
from simulator.passive_discovery import classify, fingerprint


def signed(client, creds, payload, nonce=None, corrupt=False):
    content = json.dumps(payload).encode()
    ts = str(int(time.time()))
    nonce = nonce or secrets.token_hex(16)
    signature = sign(creds["signing_secret"], ts, nonce, content)
    if corrupt:
        signature = "bad-signature"
    return client.post("/api/v1/discovery", content=content, headers={
        "Content-Type": "application/json", "X-Device-Id": creds["device_id"],
        "X-API-Key": creds["api_key"], "X-Timestamp": ts, "X-Nonce": nonce, "X-Signature": signature})


def test_passive_classifier():
    query = b"\x00\x00\x00\x00" + b"\x00"*8 + b"_mqtt"
    response = b"\x00\x00\x80\x00" + b"\x00"*8 + b"_mqtt"
    assert classify("mdns", query) is None
    assert classify("mdns", response) == "mqtt"
    assert classify("ssdp", b"M-SEARCH * HTTP/1.1") is None
    assert classify("ssdp", b"NOTIFY * HTTP/1.1\r\nNTS: ssdp:alive\r\nNT: mediaserver") == "media"
    assert fingerprint("192.168.1.2", "test-secret") == fingerprint("192.168.1.2", "test-secret")
    assert "192.168.1.2" not in fingerprint("192.168.1.2", "test-secret")


def test_signed_gateway_discovery(monkeypatch):
    with TestClient(app, base_url="https://testserver") as c:
        api_guardrails.limiter.reset()
        api_guardrails.admin_failures.reset()
        monkeypatch.setattr(config, "ADMIN_TOKEN", "discovery-integration-admin-123")
        headers = {"X-Admin-Token": config.ADMIN_TOKEN}
        assert c.get("/api/discovery/overview").status_code == 401
        assert c.post("/api/discovery/observations/1/review", json={"status": "reviewed"}).status_code == 401
        def register(device_id, device_type):
            resp = c.post("/api/v1/devices/register", headers=headers, json={"device_id": device_id, "device_type": device_type})
            assert resp.status_code == 200
            return resp.json()
        gateway = register("TEST-DISCOVERY-GW", "discovery_gateway")
        regular = register("TEST-DISCOVERY-SENSOR", "env_sensor")
        observation = {"fingerprint": "1"*64, "protocol": "mdns", "service_hint": "mqtt"}
        batch = {"observations": [observation]}
        assert signed(c, regular, batch).status_code == 403
        assert signed(c, gateway, batch, corrupt=True).status_code == 401
        assert signed(c, gateway, {"observations": [{**observation, "url": "http://example.invalid"}]}).status_code == 422
        assert signed(c, gateway, {"observations": [observation, observation]}).json()["observations"] == 1
        nonce = secrets.token_hex(16)
        assert signed(c, gateway, batch, nonce=nonce).status_code == 200
        assert signed(c, gateway, batch, nonce=nonce).status_code == 401
        result = c.get("/api/discovery/overview", headers=headers).json()
        row = next(x for x in result["observations"] if x["gateway_id"] == gateway["device_id"])
        assert row["sightings"] == 2 and not row["identity_verified"]
        assert result["summary"]["gateways_recently_reporting"] >= 1
        assert row["fingerprint"] == "1"*12
        assert c.post(f"/api/discovery/observations/{row['id']}/review", headers=headers,
                      json={"status": "reviewed"}).json()["identity_verified"] is False
        assert c.post(f"/api/discovery/observations/{row['id']}/review", headers=headers,
                      json={"status": "trusted"}).status_code == 422
        monkeypatch.setattr(iot_discovery, "MAX_OBSERVATIONS", 1)
        assert signed(c, gateway, {"observations": [{**observation, "fingerprint": "2"*64}]}).json()["capacity_ignored"] == 1
        assert signed(c, gateway, {"observations": []}).status_code == 200
        assert "gateways_registered" in mcp_server.iot_detection_evidence()
        assert "iot_detection" in c.get("/api/workspace/overview", headers=headers).json()
        assert c.post("/api/v1/devices/TEST-DISCOVERY-GW/revoke", headers=headers).status_code == 200
        assert signed(c, gateway, batch).status_code == 401
        api_guardrails.limiter.reset()
        api_guardrails.admin_failures.reset()
