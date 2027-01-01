"""Operator modules are private, bounded, persistent, and read-only toward equipment."""
import os
import tempfile

os.environ.setdefault("DATABASE_URL", f"sqlite:///{tempfile.mkdtemp()}/test.db")
os.environ["ADMIN_TOKEN"] = "test-admin"
os.environ["AGENT_MODE"] = "rules"
os.environ["AGENT_INTERVAL_SECONDS"] = "0"

from fastapi.testclient import TestClient

from backend import api_guardrails, config, workspace
from backend.database import session_scope
from backend.main import app
from backend.models import AgentRun


def test_workspace(monkeypatch):
    with TestClient(app, base_url="https://testserver") as client:
        api_guardrails.limiter.reset()
        api_guardrails.admin_failures.reset()
        monkeypatch.setattr(config, "ADMIN_TOKEN", "workspace-test-secret-123456789")
        headers = {"X-Admin-Token": config.ADMIN_TOKEN}
        url = "/api/workspace"
        assert client.get(url + "/overview").status_code == 401
        assert client.post(url + "/notes", json={"kind": "message", "text": "Test"}).status_code == 401
        assert client.post(url + "/ask", json={"question": "Status?"}).status_code == 401
        data = client.get(url + "/overview", headers=headers).json()
        assert "registered_devices" in data["snapshot"]
        assert len(data["tracker"]["agents"]) == 5
        assert config.ADMIN_TOKEN not in str(data["settings"])
        assert client.post(url + "/ask", headers=headers, json={"question": "Status?"}).status_code == 503
        msg = client.post(url + "/notes", headers=headers, json={"kind": "message", "text": "Handover note"})
        assert msg.status_code == 201
        with session_scope() as db:
            row = AgentRun(mode="rules", status="completed", summary="Test report")
            db.add(row)
            db.flush()
            run_id = row.id
        feedback = client.post(url + "/notes", headers=headers,
                               json={"kind": "feedback", "text": "Clear report", "run_id": run_id, "rating": "helpful"})
        assert feedback.status_code == 201
        assert client.post(url + "/notes", headers=headers,
                           json={"kind": "feedback", "text": "Missing report"}).status_code == 422
        data = client.get(url + "/overview", headers=headers).json()
        assert {msg.json()["id"], feedback.json()["id"]}.issubset({v["id"] for v in data["notes"]})
        assert data["tracker"]["mode"] == "rules"
        assert all(a["status"] == "not run as CrewAI" for a in data["tracker"]["agents"])
        monkeypatch.setattr(workspace, "_chat_available", lambda: True)
        monkeypatch.setattr(workspace, "CHAT_LIMIT", 1)
        observed = []
        def fake_model(question, facts):
            observed.append((question, facts))
            return "Review the dashboard."
        monkeypatch.setattr(workspace, "_ask_claude", fake_model)
        response = client.post(url + "/ask", headers=headers, json={"question": config.ADMIN_TOKEN + " status?"})
        assert response.status_code == 200 and response.json()["advisory"] is True
        assert config.ADMIN_TOKEN not in str(observed)
        assert "Handover note" not in str(observed)
        assert set(observed[0][1]) == {"current_counts", "recent_demo_readings", "window_minutes", "historical_evidence", "references", "knowledge_domain", "review_focus", "iot_detection"}
        assert client.post(url + "/ask", headers=headers, json={"question": "Again?"}).status_code == 429
        assert len(observed) == 1
        api_guardrails.limiter.reset()
        api_guardrails.admin_failures.reset()
