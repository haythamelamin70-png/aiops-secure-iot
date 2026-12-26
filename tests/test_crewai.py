"""Runs the real CrewAI crew (five agents, real tools, real Anthropic client) against a local stand-in
for the Claude API. The stand-in rejects requests Claude Opus 5.5 would reject, so this checks the
integration without a key or cost. It does NOT check the quality of real Claude answers."""
from __future__ import annotations

import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

os.environ.setdefault("DATABASE_URL", f"sqlite:///{tempfile.mkdtemp()}/test.db".replace("\\", "/"))
os.environ["ADMIN_TOKEN"] = "test-admin"
os.environ["AGENT_MODE"] = "rules"
os.environ["AGENT_INTERVAL_SECONDS"] = "0"

import crewai  # noqa: E402,F401  (a hard import: a broken CrewAI install must fail, not skip)
import pytest  # noqa: E402

from backend import config  # noqa: E402
from backend.agents import runner  # noqa: E402
from backend.database import session_scope  # noqa: E402
from backend.models import AgentRun  # noqa: E402
from backend.seed import init_db  # noqa: E402

GOOD_REPORT = {"risk_level": "high", "summary": "Cold storage needs attention today.",
               "health_findings": ["CLD-C01 degraded"], "anomaly_findings": [], "security_findings": [],
               "maintenance_findings": [], "actions": [
                   {"priority": "urgent", "device_id": "CLD-C01", "action": "Inspect HVAC", "owner": "Facilities"}]}
ROLES = ("Device Health Agent", "Anomaly Detection Agent", "Cybersecurity Agent", "Maintenance Agent",
         "AIOps Incident Commander")
TOOL_INPUT = {
    "create_alert": {"device_id": "FLEET", "severity": "warning", "category": "anomaly", "title": "Fake Claude alert",
                     "message": "m", "recommended_action": "a"},
    "create_maintenance_recommendation": {"device_id": "MTR-D02", "priority": "high", "action": "Fake Claude job",
                                          "reason": "r"},
    "quarantine_device": {"device_id": "MTR-D02", "reason": "no evidence"},
    "device_report": {"device_id": "CLD-C01"},
}


def _problems(req: dict) -> str | None:
    """Request rules of Claude Opus 5.5 (a 400 from the real API)."""
    if req.get("model") != "claude-opus-5-5":
        return f"unknown model {req.get('model')}"
    if any(k in req for k in ("temperature", "top_p", "top_k")):
        return "sampling parameters are not supported"
    if (req.get("thinking") or {}).get("type") in ("enabled", "disabled"):
        return "thinking type not supported"
    if (req.get("tool_choice") or {}).get("type") in ("any", "tool"):
        return "forced tool_choice not supported"
    if req["messages"][-1]["role"] == "assistant":
        return "prefill not supported"
    return None


@pytest.fixture
def fake_claude(monkeypatch):
    state = {"requests": [], "rejected": [], "reports": [json.dumps({"risk_level": "nonsense"}), json.dumps(GOOD_REPORT)],
             "mode": "ok"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path.split("?")[0].endswith("/count_tokens"):
                return self._send(200, {"input_tokens": 10})
            text = json.dumps(req)
            state["requests"].append(req)
            if problem := _problems(req):
                state["rejected"].append(problem)
                return self._send(400, {"type": "error", "error": {"type": "invalid_request_error", "message": problem}})
            if state["mode"] == "refusal":
                return self._message([], "refusal")
            thinking = {"type": "thinking", "thinking": "", "signature": "sig"}
            if req.get("tools") and "tool_result" not in text:
                return self._message([thinking] + [
                    {"type": "tool_use", "id": f"toolu_{len(state['requests'])}_{i}", "name": t["name"],
                     "input": TOOL_INPUT.get(t["name"], {})} for i, t in enumerate(req["tools"])], "tool_use")
            answer = "- finding from the fake model"
            if ROLES[-1] in json.dumps(req.get("system", "")) + json.dumps(req["messages"][:1]):
                answer = state["reports"].pop(0) if len(state["reports"]) > 1 else state["reports"][0]
            return self._message([thinking, {"type": "text", "text": answer}], "end_turn")

        def _message(self, content, stop):
            self._send(200, {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
                             "content": content, "stop_reason": stop, "stop_sequence": None,
                             "usage": {"input_tokens": 10, "output_tokens": 10}})

        def _send(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key-for-local-test")
    monkeypatch.setattr(config, "AGENT_MODE", "auto")
    monkeypatch.setattr(config, "CREW_LLM_MODEL", "anthropic/claude-opus-5-5")
    init_db()
    yield state
    server.shutdown()


def _run() -> dict:
    run_id = runner.run_agents("test")
    with session_scope() as db:
        run = db.get(AgentRun, run_id)
        return {"mode": run.mode, "status": run.status, "error": run.error, "risk": run.risk_level,
                "report": json.loads(run.report)}


def test_five_agents_run_with_tools_and_guardrails(fake_claude):
    run = _run()
    assert not fake_claude["rejected"], fake_claude["rejected"]
    assert (run["mode"], run["status"], run["risk"]) == ("crewai", "completed", "high"), run["error"]
    sent = json.dumps(fake_claude["requests"])
    for role in ROLES:
        assert role in sent, f"{role} never called the model"
    assert "Independently collected database observations" in sent
    assert "trusted_anomalies" in sent
    assert "<tool_data>" in sent  # tool results reach the model fenced as untrusted data
    events = run["report"]["guardrail_events"]
    assert any(e["action"] == "alerts" and e["allowed"] for e in events)
    assert any(e["action"] == "recommendations" and e["allowed"] for e in events)
    assert any(e["action"] == "quarantines" and not e["allowed"] for e in events)  # no evidence -> blocked
    assert any(e["action"] == "output_validation" and not e["allowed"] for e in events)  # bad report was retried


def test_refused_request_falls_back_to_rules(fake_claude):
    fake_claude["mode"] = "refusal"
    run = _run()
    assert (run["mode"], run["status"]) == ("rules", "completed")
    assert run["error"] and "fallback" in run["report"]["note"].lower()
