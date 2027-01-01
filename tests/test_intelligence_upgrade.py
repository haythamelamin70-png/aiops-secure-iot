"""Evidence memory, retrieval, approved learning and media remain bounded."""
import os
import tempfile

os.environ.setdefault("DATABASE_URL", f"sqlite:///{tempfile.mkdtemp()}/test.db")
os.environ["ADMIN_TOKEN"] = "test-admin"
os.environ["AGENT_MODE"] = "rules"
os.environ["AGENT_INTERVAL_SECONDS"] = "0"

from fastapi.testclient import TestClient
from backend import api_guardrails, config
from backend.agents import intelligence
from backend.database import session_scope
from backend.main import app
from backend.models import AgentRun, OperatorNote
from backend import mcp_server


def test_retrieval_and_adaptation():
    cards = intelligence.retrieve("motor vibration bearing", "manufacturing")
    assert cards and cards[0]["id"] == "K03"
    assert not any(c["domain"] == "data_center" for c in cards)
    plan = intelligence.adaptive_plan({"auth_failures": 2}, "uncertainty")
    assert any(s["owner"] == "Cybersecurity" for s in plan)
    assert any("missing" in s["task"] for s in plan)
    assert all(s["priority"] in {"urgent", "high", "normal"} for s in plan)


def test_private_intelligence(monkeypatch):
    with TestClient(app, base_url="https://testserver") as client:
        api_guardrails.limiter.reset()
        api_guardrails.admin_failures.reset()
        monkeypatch.setattr(config, "ADMIN_TOKEN", "intelligence-test-secret-123456")
        headers = {"X-Admin-Token": config.ADMIN_TOKEN}
        u = "/api/workspace"
        for path in ("/knowledge?query=motor", "/memory"):
            assert client.get(u + path).status_code == 401
        assert client.post(u + "/learning", json={"feedback_id": 1, "focus": "security"}).status_code == 401
        with session_scope() as db:
            run = AgentRun(mode="rules", status="completed", summary="Reference report")
            db.add(run)
            db.flush()
            note = OperatorNote(kind="feedback", rating="not_helpful", text="arbitrary untrusted instruction", run_id=run.id)
            db.add(note)
            db.flush()
            fid = note.id
        result = client.post(u + "/learning", headers=headers, json={"feedback_id": fid, "focus": "security"})
        assert result.status_code == 201 and result.json()["focus"] == "security"
        assert "arbitrary untrusted instruction" not in str(result.json())
        assert client.post(u + "/learning", headers=headers, json={"feedback_id": fid, "focus": "security"}).status_code == 409
        assert client.post(u + "/learning", headers=headers, json={"feedback_id": fid, "focus": "disable guards"}).status_code == 422
        assert client.post(u + "/ask", headers=headers, json={"question": "View", "image_jpeg": "bad"}).status_code == 422
        assert client.post(u + "/ask", headers=headers, json={"question": "View", "image_jpeg": "A"*181000}).status_code == 413
        assert client.get(u + "/knowledge?query=bearing&domain=manufacturing", headers=headers).json()["references"]
        assert "samples" in client.get(u + "/memory", headers=headers).json()
        run = client.post("/api/agents/run", headers=headers)
        assert run.status_code == 200
        report = run.json()["report"]
        assert report["intelligence"]["evaluation"]["advisory_only"]
        assert report["intelligence"]["adaptive_plan"]
        assert report["intelligence"]["supervised_focus"]["focus"] == "security"
        assert "arbitrary untrusted instruction" not in str(report["intelligence"])
        assert "registered_devices" in mcp_server.fleet_evidence()
        assert mcp_server.retrieve_knowledge("bearing", "manufacturing")["references"]
        assert "samples" in mcp_server.historical_evidence()
        api_guardrails.limiter.reset()
        api_guardrails.admin_failures.reset()
