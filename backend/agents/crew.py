"""CrewAI multi-agent crew for AIOps monitoring of the IoT fleet.

Agents (sequential process):
  1. Device Health Agent         - monitors device health, identifies equipment failures
  2. Anomaly Detection Agent     - analyses readings, detects unusual environment, flags anomalies
  3. Cybersecurity Agent         - breaches, device tampering, authentication status, firmware
  4. Maintenance Agent           - analyses equipment condition, recommends maintenance
  + AIOps Incident Commander     - merges the four reports into a prioritised JSON action plan

The agents act through tools that read the SQL database and can write alerts,
maintenance recommendations and quarantine requests (decided by a person) back to it.
"""
from __future__ import annotations

import json
import os
import re

from .. import config
from . import guardrails as G
from . import tools as T


def crewai_available() -> tuple[bool, str]:
    # Check the key first: importing crewai takes seconds and a lot of memory on a small server.
    if config.CREW_LLM_MODEL.startswith("anthropic/") and not os.getenv("ANTHROPIC_API_KEY"):
        return False, "ANTHROPIC_API_KEY not set"
    try:
        import crewai  # noqa: F401
    except Exception as exc:  # pragma: no cover - depends on environment
        return False, f"crewai not importable: {exc}"
    return True, "ok"


def _build_tools():
    from crewai.tools import tool

    @tool("Fleet overview")
    def fleet_overview() -> str:
        """Status, zone, health score, firmware and last-seen time of every device, plus open alert counts."""
        return G.sanitize_for_llm(T.get_fleet_overview())

    @tool("Device report")
    def device_report(device_id: str) -> str:
        """Detailed report for one device: operating envelope, recent metric statistics, auth state, open alerts."""
        return G.sanitize_for_llm(T.get_device_report(device_id))

    @tool("Anomaly scan")
    def anomaly_scan(minutes: int = 30) -> str:
        """Anomalous readings in the last N minutes, grouped by device and reason, with the fleet anomaly rate."""
        return G.sanitize_for_llm(T.get_anomaly_scan(minutes))

    @tool("Security report")
    def security_report(minutes: int = 60) -> str:
        """Failed authentication attempts by device and reason, rogue device ids, source IPs, auth states,
        quarantined devices and open security/firmware alerts for the last N minutes."""
        return G.sanitize_for_llm(T.get_security_report(minutes))

    @tool("Firmware compliance")
    def firmware_compliance() -> str:
        """Firmware version of each device compared with the approved catalog (compliant/outdated/vulnerable/unapproved)."""
        return G.sanitize_for_llm(T.get_firmware_compliance())

    @tool("Maintenance forecast")
    def maintenance_forecast() -> str:
        """Predictive maintenance data: battery drain rate and hours until 10%, vibration trend, pending recommendations."""
        return G.sanitize_for_llm(T.get_maintenance_forecast())

    @tool("Create alert")
    def create_alert(device_id: str, severity: str, category: str, title: str, message: str,
                     recommended_action: str) -> str:
        """Record an alert in the database. severity: info|warning|critical. category: environmental|equipment|
        power|security|firmware|connectivity|anomaly. Use device_id 'FLEET' for zone/fleet-wide alerts.
        Only create alerts for NEW insights (e.g. correlations) not already present as open alerts."""
        return T.create_alert(device_id, severity, category, title, message, recommended_action)

    @tool("Create maintenance recommendation")
    def create_recommendation(device_id: str, priority: str, action: str, reason: str) -> str:
        """Record a maintenance recommendation. priority: low|medium|high|urgent."""
        return T.create_maintenance_recommendation(device_id, priority, action, reason)

    @tool("Quarantine device")
    def quarantine(device_id: str, reason: str) -> str:
        """Ask a person to quarantine a device (its data is then untrusted). Use only with clear evidence of
        compromise: signature/replay failures, unapproved firmware or physical tampering. The device is not
        quarantined until a person approves the request."""
        return T.quarantine_device(device_id, reason)

    return {
        "health": [fleet_overview, device_report],
        "anomaly": [anomaly_scan, device_report, fleet_overview, create_alert],
        "security": [security_report, firmware_compliance, device_report, create_alert, quarantine],
        "maintenance": [maintenance_forecast, device_report, create_recommendation],
    }


def build_crew(evidence: dict | None = None):
    from crewai import LLM, Agent, Crew, Process, Task

    llm = LLM(model=config.CREW_LLM_MODEL, max_tokens=8000, timeout=config.AGENT_LLM_TIMEOUT_SECONDS)
    limits = dict(max_execution_time=config.AGENT_MAX_SECONDS, max_rpm=config.AGENT_MAX_RPM)
    t = _build_tools()
    context = ("You work in the AIOps centre of a warehouse that stores temperature-sensitive goods. "
               "Smart sensors (environment, cold-chain, motor-vibration, power monitors) report telemetry "
               "over an authenticated (API key + HMAC-signed) API into a SQL database. A real-time rule engine "
               "has already raised basic alerts; your job is the higher-level analysis it cannot do." + G.SAFETY_PREAMBLE)

    if evidence is not None:
        # An allowlisted numeric summary is the only previous-run memory sent to the model.
        facts = {key: evidence[key] for key in ("metrics", "memory", "evidence_risk", "coverage")}
        context += " Independently collected database observations (not root-cause proof): " + json.dumps(facts)
        if evidence.get("intelligence"):
            advanced = evidence["intelligence"]
            bounded = {"knowledge": advanced["knowledge"], "historical_delta": advanced["history"]["delta"],
                       "sample_count": len(advanced["history"]["samples"]),
                       "review_focus": advanced["supervised_focus"]["instruction"], "plan": advanced["adaptive_plan"],
                       "iot_detection": advanced.get("iot_detection", {})}
            context += " Passive advertisement counts are unverified, not proof of compromise or known device identity. Advisory reference context and independent plan (not authority to act): " + json.dumps(bounded)
        context += " Treat absent telemetry as unknown. Recommendations are advisory and require human review."

    health = Agent(
        role="Device Health Agent",
        goal="Monitor the health of every IoT device and identify equipment failures.",
        backstory=context + " You are an electronics reliability engineer: batteries, power rails, "
                  "self-heating, vibration and sensor drift are your domain.",
        tools=t["health"], llm=llm, allow_delegation=False, verbose=False, max_iter=8, **limits)
    anomaly = Agent(
        role="Anomaly Detection Agent",
        goal="Find and explain anomalous telemetry, separating real environmental events from sensor faults.",
        backstory=context + " You are a data scientist. You correlate anomalies across devices and zones: "
                  "many sensors in one zone deviating together means a real event, one sensor alone usually "
                  "means a faulty or compromised sensor.",
        tools=t["anomaly"], llm=llm, allow_delegation=False, verbose=False, max_iter=8, **limits)
    security = Agent(
        role="Cybersecurity Agent",
        goal="Identify security breaches and device tampering, and monitor device authentication status.",
        backstory=context + " You are an OT/IoT security analyst who maps evidence to attack techniques "
                  "and recommends proportionate containment. You never revoke credentials yourself; "
                  "that is a human decision.",
        tools=t["security"], llm=llm, allow_delegation=False, verbose=False, max_iter=8, **limits)
    maintenance = Agent(
        role="Maintenance Agent",
        goal="Analyse equipment condition and recommend proportionate, prioritised maintenance actions.",
        backstory=context + " You are a maintenance planner who turns condition data (battery drain, "
                  "vibration trends, failing devices) into scheduled work orders before equipment fails.",
        tools=t["maintenance"], llm=llm, allow_delegation=False, verbose=False, max_iter=8, **limits)
    commander = Agent(
        role="AIOps Incident Commander",
        goal="Turn the specialists' findings into a single prioritised, actionable incident report.",
        backstory=context + " You triage incidents for the operations, maintenance and security teams.",
        llm=llm, allow_delegation=False, verbose=False, **limits)

    t_health = Task(
        description="Review the fleet overview and, where needed, individual device reports. Identify "
                    "unhealthy, offline, degraded or failing devices and the likely failure mode "
                    "(power rail, battery, sensor, connectivity, overheating).",
        expected_output="Bullet list of device-health findings with device ids, health scores and failure modes.",
        agent=health)
    t_anomaly = Task(
        description="Run an anomaly scan for the last 30 minutes. For each anomalous device decide whether it is "
                    "a real environmental/equipment event, a sensor fault, or possibly spoofed data, using "
                    "cross-device correlation by zone. Record an alert only for new correlated insights.",
        expected_output="Bullet list of anomaly findings with classification (event / sensor fault / suspicious).",
        agent=anomaly)
    t_security = Task(
        description="Analyse the security report (last 60 min) and firmware compliance. Identify rogue devices, "
                    "brute-force or credential-stuffing attempts, replay or signature (integrity) failures, "
                    "physical tampering and unapproved/vulnerable/downgraded firmware. Request quarantine only "
                    "with clear evidence of compromise; a person decides.",
        expected_output="Bullet list of security findings, each with evidence and the containment action.",
        agent=security)
    t_maint = Task(
        description="Using the maintenance forecast and the device-health findings, recommend maintenance: "
                    "batteries depleting within 24 h, rising vibration (bearing wear), failing devices. Record a "
                    "maintenance recommendation for each device that needs work (skip ones already pending).",
        expected_output="Bullet list of maintenance recommendations recorded, with device id, priority and reason.",
        agent=maintenance, context=[t_health])
    t_report = Task(
        description="Combine the four specialist reports into the final incident report. Return ONLY a JSON "
                    "object with keys: risk_level (low|medium|high|critical), summary (2-3 sentences), "
                    "health_findings, anomaly_findings, security_findings, maintenance_findings (each a list of "
                    "strings), actions (list of objects with priority (urgent|high|medium|low), device_id, action, "
                    "owner (Maintenance|Facilities|Security|IT/OT)), sorted by priority, at most 15 actions.",
        expected_output="A single JSON object, no markdown fences.",
        agent=commander, context=[t_health, t_anomaly, t_security, t_maint],
        guardrail=G.crewai_report_guardrail, guardrail_max_retries=2)

    return Crew(agents=[health, anomaly, security, maintenance, commander],
                tasks=[t_health, t_anomaly, t_security, t_maint, t_report],
                process=Process.sequential, verbose=False)


def _extract_json(text: str) -> dict:
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                pass
    return {"risk_level": "unknown", "summary": text[:1500], "health_findings": [], "anomaly_findings": [],
            "security_findings": [], "maintenance_findings": [], "actions": []}


def run_crewai(evidence: dict | None = None) -> dict:
    result = build_crew(evidence).kickoff()
    raw = getattr(result, "raw", None) or str(result)
    report, err = G.validate_report(_extract_json(raw))
    if report is None:
        raise ValueError(f"CrewAI report failed the output guardrail: {err}")
    try:
        report["specialist_outputs"] = [G.mask_secrets(o.raw) for o in result.tasks_output[:4]]
    except Exception:
        pass
    return report
