"""Deterministic fallback agents with the same roles as the CrewAI crew.

Used when no LLM is configured, so the whole system runs end to end offline.
Each agent reads the same tool outputs the LLM agents see, applies expert rules
(cross-device correlation, trend analysis, threat heuristics) and writes alerts /
recommendations through the same tool functions.

Agents: Device Health, Anomaly Detection, Cybersecurity, Maintenance, then an
Incident Commander step that merges the four reports.
"""
from __future__ import annotations

import json
from collections import defaultdict

from . import tools

SRC = "rule-agent"
MAX_FINDINGS = 25       # per section; the report schema allows 30
MAX_ROGUES_LISTED = 5   # device ids are attacker-chosen, so a flood must not crowd out real findings


def _cap(findings: list[str]) -> list[str]:
    extra = len(findings) - MAX_FINDINGS
    return findings if extra <= 0 else findings[:MAX_FINDINGS] + [f"... and {extra} more."]


class DeviceHealthAgent:
    """Monitors device health and identifies equipment failures."""
    role = "Device Health Agent"

    def run(self) -> dict:
        fleet = json.loads(tools.get_fleet_overview())
        findings, actions, failing = [], [], []
        for d in fleet["devices"]:
            if d["health"] < 50:
                failing.append(d["device_id"])
                findings.append(f"{d['device_id']} health {d['health']}/100 ({d['status']}): probable equipment failure.")
                actions.append({"priority": "high" if d["health"] < 30 else "medium", "device_id": d["device_id"],
                                "action": "Run diagnostics / inspect equipment", "owner": "Maintenance"})
            elif d["health"] < 75:
                findings.append(f"{d['device_id']} degraded (health {d['health']}/100).")
        offline = [d["device_id"] for d in fleet["devices"] if d["status"] == "offline"]
        if offline:
            findings.append(f"Offline devices: {', '.join(offline)}.")
            actions += [{"priority": "medium", "device_id": x, "action": "Restore connectivity / power",
                         "owner": "Field technician"} for x in offline]
        return {"agent": self.role, "findings": findings, "actions": actions, "failing_devices": failing,
                "average_health": fleet["average_health"]}


class AnomalyDetectionAgent:
    """Analyses sensor readings, detects unusual environmental readings, raises anomaly flags."""
    role = "Anomaly Detection Agent"

    def run(self) -> dict:
        scan = json.loads(tools.get_anomaly_scan(30))
        fleet = json.loads(tools.get_fleet_overview())
        zone_of = {d["device_id"]: d["zone"] for d in fleet["devices"]}
        findings, actions = [], []
        # Correlate: several devices in one zone with environmental issues -> real
        # environmental event (HVAC), a single device -> likely sensor fault.
        zones = defaultdict(list)
        for dev, reasons in scan["devices"].items():
            if any("temperature" in r.lower() or "humidity" in r.lower() for r in reasons):
                zones[zone_of.get(dev, "?")].append(dev)
        for zone, devs in zones.items():
            if len(devs) >= 2:
                findings.append(f"Correlated environmental anomaly across {len(devs)} devices in {zone}: "
                                "probable HVAC/refrigeration failure.")
                tools.create_alert("", "critical", "environmental", f"Zone-wide environmental event: {zone}",
                                   f"Devices {', '.join(devs)} show simultaneous anomalies.",
                                   "Dispatch facilities team to check HVAC/refrigeration.", SRC)
                actions.append({"priority": "urgent", "device_id": ",".join(devs),
                                "action": f"Inspect HVAC in {zone}", "owner": "Facilities"})
            else:
                findings.append(f"Isolated environmental anomaly on {devs[0]}: likely local sensor fault or open door.")
                tools.create_alert(devs[0], "warning", "anomaly", "Isolated sensor anomaly",
                                   "Single-device environmental deviation not seen by neighbours.",
                                   "Verify sensor against a reference instrument.", SRC)
                actions.append({"priority": "medium", "device_id": devs[0],
                                "action": "Verify sensor against reference thermometer", "owner": "Maintenance"})
        correlated = {d for devs in zones.values() for d in devs}
        for dev, reasons in scan["devices"].items():
            total = sum(reasons.values())
            if total >= 5 and dev not in correlated:
                findings.append(f"{dev}: {total} anomalous readings ({', '.join(reasons)}).")
        return {"agent": self.role, "findings": findings, "actions": actions,
                "anomaly_rate": scan["anomaly_rate"]}


class CybersecurityAgent:
    """Identifies security breaches, device tampering and monitors authentication status."""
    role = "Cybersecurity Agent"

    def run(self) -> dict:
        sec = json.loads(tools.get_security_report(60))
        fw = json.loads(tools.get_firmware_compliance())
        findings, actions = [], []
        rogues = sec["rogue_device_ids"]
        if len(rogues) > MAX_ROGUES_LISTED:
            findings.append(f"{sec['rogue_device_count']} different unregistered device ids attempted to connect "
                            "(device-id enumeration or flooding).")
        for rogue in rogues[:MAX_ROGUES_LISTED]:
            findings.append(f"Rogue device id '{rogue}' attempted to connect from "
                            f"{', '.join(sec['source_ips'].get(rogue, []))}.")
            actions.append({"priority": "urgent", "device_id": rogue,
                            "action": "Block source IP at gateway firewall", "owner": "Security"})
        for dev, reasons in sec["failures_by_device"].items():
            if dev in sec["rogue_device_ids"]:
                continue
            n = sum(reasons.values())
            if any(reasons.get(k) for k in ("bad_signature", "replayed_nonce", "identity_mismatch")):
                findings.append(f"{dev}: integrity attacks detected ({reasons}).")
                tools.quarantine_device(dev, f"Integrity failures in last hour: {reasons}", SRC)
                actions.append({"priority": "urgent", "device_id": dev,
                                "action": "Rotate credentials and inspect network path (MITM?)", "owner": "Security"})
            elif n >= 3:
                findings.append(f"{dev}: {n} failed authentications ({reasons}) - possible credential stuffing.")
                actions.append({"priority": "high", "device_id": dev,
                                "action": "Rotate device API key", "owner": "Security"})
        if sec.get("locked_or_revoked"):
            findings.append(f"Authentication status: locked/revoked devices {', '.join(sec['locked_or_revoked'])} "
                            f"(states {sec.get('auth_states')}).")
        for item in fw["devices"]:
            if item["state"] == "unapproved":
                findings.append(f"{item['device_id']} runs unapproved firmware {item['version']}.")
                actions.append({"priority": "urgent", "device_id": item["device_id"],
                                "action": "Reflash signed firmware", "owner": "Security"})
            elif item["state"] == "vulnerable":
                findings.append(f"{item['device_id']} firmware {item['version']} vulnerable ({item['cves']}).")
                actions.append({"priority": "high", "device_id": item["device_id"],
                                "action": f"Upgrade firmware to {item['latest']}", "owner": "IT/OT"})
        for a in sec["open_security_alerts"]:
            if a["title"] == "Physical tamper detected":
                findings.append(f"{a['device_id']}: physical tamper switch triggered.")
                actions.append({"priority": "urgent", "device_id": a["device_id"],
                                "action": "Physical inspection by security", "owner": "Security"})
        return {"agent": self.role, "findings": findings, "actions": actions,
                "failed_auth_attempts": sec["failed_auth_attempts"], "firmware": fw["summary"]}


class MaintenanceAgent:
    """Analyses equipment condition and recommends maintenance actions."""
    role = "Maintenance Agent"

    def run(self, failing_devices: list[str] | None = None) -> dict:
        forecast = json.loads(tools.get_maintenance_forecast())
        findings, actions = [], []
        for f in forecast["devices"]:
            hrs = f.get("hours_until_10pct")
            if hrs is not None and hrs < 24:
                prio = "high" if hrs < 6 else "medium"
                findings.append(f"{f['device_id']} battery predicted to reach 10% in {hrs} h.")
                tools.create_maintenance_recommendation(
                    f["device_id"], prio, "Replace battery (predicted depletion)",
                    f"Drain {f['battery_drain_pct_per_hour']}%/h, {hrs} h until 10%.", SRC)
                actions.append({"priority": prio, "device_id": f["device_id"],
                                "action": "Replace battery", "owner": "Maintenance"})
            trend = f.get("vibration_trend_per_hour")
            if trend is not None and trend > 0.5 and f.get("vibration_mm_s", 0) > 3:
                findings.append(f"{f['device_id']} vibration rising {trend} mm/s per hour (bearing wear).")
                tools.create_maintenance_recommendation(
                    f["device_id"], "high", "Predictive maintenance: bearing inspection",
                    f"Vibration trending up {trend} mm/s/h (now {f['vibration_mm_s']} mm/s).", SRC)
                actions.append({"priority": "high", "device_id": f["device_id"],
                                "action": "Inspect bearings before failure", "owner": "Maintenance"})
        for dev in failing_devices or []:
            msg = tools.create_maintenance_recommendation(
                dev, "high", "Corrective maintenance: diagnose failing device",
                "Device health score below 50 reported by the Device Health Agent.", SRC)
            if msg.startswith("Recommendation recorded"):
                findings.append(f"{dev}: corrective maintenance scheduled.")
        return {"agent": self.role, "findings": findings, "actions": actions}


class IncidentCommanderAgent:
    role = "AIOps Incident Commander"

    def run(self, reports: dict[str, dict]) -> dict:
        actions = [a for r in reports.values() for a in r["actions"]]
        order = {"urgent": 0, "high": 1, "medium": 2, "low": 3}
        seen, unique = set(), []
        for a in sorted(actions, key=lambda a: order.get(a["priority"], 9)):
            key = (a["device_id"], a["action"])
            if key not in seen:
                seen.add(key)
                unique.append(a)
        urgent = sum(1 for a in unique if a["priority"] == "urgent")
        high = sum(1 for a in unique if a["priority"] == "high")
        risk = "critical" if urgent >= 2 else "high" if urgent or high >= 2 else "medium" if unique else "low"
        health = reports["health"].get("average_health")
        summary = (f"Fleet health {health}/100. {len(unique)} actions ({urgent} urgent, {high} high). "
                   f"{reports['security'].get('failed_auth_attempts', 0)} failed auth attempts in the last hour. "
                   f"Overall risk: {risk.upper()}.")
        return {
            "risk_level": risk, "summary": summary,
            "health_findings": _cap(reports["health"]["findings"]),
            "anomaly_findings": _cap(reports["anomaly"]["findings"]),
            "security_findings": _cap(reports["security"]["findings"]),
            "maintenance_findings": _cap(reports["maintenance"]["findings"]),
            "actions": unique[:15],
        }


def run_rule_crew() -> dict:
    health = DeviceHealthAgent().run()
    reports = {
        "health": health,
        "anomaly": AnomalyDetectionAgent().run(),
        "security": CybersecurityAgent().run(),
        "maintenance": MaintenanceAgent().run(health.get("failing_devices")),
    }
    return IncidentCommanderAgent().run(reports)
