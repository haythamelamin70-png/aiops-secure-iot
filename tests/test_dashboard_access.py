"""Public demo and private browser access must remain separate."""
import os
import tempfile
from datetime import timedelta

os.environ.setdefault("DATABASE_URL", f"sqlite:///{tempfile.mkdtemp()}/test.db")
os.environ["ADMIN_TOKEN"] = "test-admin"
os.environ["AGENT_MODE"] = "rules"
os.environ["AGENT_INTERVAL_SECONDS"] = "0"

from fastapi.testclient import TestClient
from sqlalchemy import update

from backend import api_guardrails, config, dashboard_session
from backend.database import session_scope
from backend.main import app
from backend.models import DashboardCredential, utcnow

ORIGIN = {"Origin": "https://testserver", "X-AIOps-Session": "1"}


def test_public_and_private_dashboard(monkeypatch):
    with TestClient(app, base_url="https://testserver") as c:
        api_guardrails.limiter.reset()
        api_guardrails.admin_failures.reset()
        monkeypatch.setattr(config, "REQUIRE_AUTH_FOR_READS", True)
        monkeypatch.setattr(config, "ADMIN_TOKEN", "a-strong-test-admin-credential-123456")
        assert "Public dashboard" in c.get("/").text
        assert "Run AI agents" in c.get("/admin").text
        payload = c.get("/api/public/demo").json()
        assert set(payload) == {"simulated", "sensors"} and payload["simulated"]
        assert len(payload["sensors"]) == 12
        for sensor in payload["sensors"]:
            assert set(sensor) == {"sensor", "reporting", "temperature_c", "humidity_pct", "voltage_v", "vibration_mm_s"}
            assert sensor["sensor"].startswith("Demo sensor ")
        for path in ("/api/summary", "/api/agents/runs", "/api/workspace/overview"):
            assert c.get(path).status_code == 401
        assert c.post("/api/agents/run").status_code == 401
        code = dashboard_session.issue_login()
        assert c.post("/api/session/exchange", json={"code": code}).status_code == 403
        response = c.post("/api/session/exchange", json={"code": code}, headers=ORIGIN)
        assert response.status_code == 200
        cookie = response.headers["set-cookie"].lower()
        assert all(flag in cookie for flag in ("__host-aiops-session", "secure", "httponly", "samesite=strict"))
        assert c.post("/api/session/exchange", json={"code": code}, headers=ORIGIN).status_code == 401
        assert c.get("/api/summary").status_code == 200
        assert c.get("/api/workspace/overview").status_code == 200
        note = {"kind": "message", "text": "Private operator note"}
        assert c.post("/api/workspace/notes", json=note).status_code == 401
        assert c.post("/api/workspace/notes", json=note, headers=ORIGIN).status_code == 201
        assert c.post("/api/agents/run").status_code == 401
        assert c.post("/api/agents/run", headers={**ORIGIN, "Origin": "https://other.example"}).status_code == 401
        assert c.post("/api/v1/devices/register", headers=ORIGIN, json={"device_id": "TEST-SESSION"}).status_code == 401
        assert c.post("/api/session/logout", headers=ORIGIN).status_code == 200
        assert c.get("/api/summary").status_code == 401
        expired = dashboard_session.issue_login()
        with session_scope() as db:
            db.execute(update(DashboardCredential).where(DashboardCredential.kind == "grant")
                       .values(expires_at=utcnow() - timedelta(seconds=1)))
        assert c.post("/api/session/exchange", json={"code": expired}, headers=ORIGIN).status_code == 401
        code = dashboard_session.issue_login()
        assert c.post("/api/session/exchange", json={"code": code}, headers=ORIGIN).status_code == 200
        monkeypatch.setattr(config, "ADMIN_TOKEN", "a-different-admin-credential-123456")
        assert c.get("/api/summary").status_code == 401
        api_guardrails.limiter.reset()
        api_guardrails.admin_failures.reset()
