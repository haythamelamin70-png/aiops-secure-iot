"""Regenerates colab_sensor_simulator.ipynb from sensor_simulator.py so both stay in sync.

    python simulator/build_notebook.py
"""
import json
from pathlib import Path

HERE = Path(__file__).parent
SRC = (HERE / "sensor_simulator.py").read_text(encoding="utf-8")


def md(text):
    return {"cell_type": "markdown", "metadata": {}, "source": text.strip("\n").splitlines(keepends=True)}


def code(text):
    return {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
            "source": text.strip("\n").splitlines(keepends=True)}


cells = [
    md("""
# AIOps Secure IoT Monitoring — Sensor Simulator (Google Colab)

This notebook simulates the warehouse's smart sensors (temperature, humidity, battery, power rails,
motor vibration, RSSI, tamper switch, firmware version) and streams **HMAC-signed** telemetry to the
Python backend API. The backend stores it in the SQL database, runs real-time AIOps checks, and the
**CrewAI agents** analyse device health, anomalies and security breaches. Results appear on the HTML dashboard.

**Fault and attack scenarios injected:** failing battery, bearing wear, HVAC failure (correlated across two
cold-room probes), stuck sensor, power surge/brown-out, brute-force login, replay attack, payload tampering
(MITM), rogue device, physical tamper, firmware downgrade, malicious firmware, data spoofing.
"""),
    md("""
## 1. Make the backend reachable from Colab

Colab needs a reachable HTTPS URL. Use a deployed instance or an HTTPS tunnel to your local backend.
Before opening a tunnel, set a unique `ADMIN_TOKEN` and `REQUIRE_AUTH_FOR_READS=true` in the backend's `.env`.
Use a dedicated demo backend because provisioning rotates the simulated devices' credentials.
On the machine running the backend:

```powershell
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
cloudflared tunnel --url http://localhost:8000      # or: ngrok http 8000
```

Copy the HTTPS URL into `BASE_URL`. The notebook prompts for the backend's `ADMIN_TOKEN` when streaming starts.
"""),
    code("!pip -q install requests pandas matplotlib"),
    code("""
BASE_URL = "https://YOUR-TUNNEL.trycloudflare.com"   # backend URL (no trailing slash)
INTERVAL_SECONDS = 2                                  # seconds between telemetry rounds
TICKS = 100                                           # rounds; scenarios run between tick 15 and 83
"""),
    md("## 2. Simulator code\nWritten to `sensor_simulator.py` and imported (identical to `simulator/sensor_simulator.py` in the project)."),
    code("%%writefile sensor_simulator.py\n" + SRC),
    code("""
import importlib, sensor_simulator as ss
importlib.reload(ss)
print(len(ss.FLEET), "devices;", len(ss.SCENARIOS), "scenarios")
"""),
    md("## 3. Explore the simulated data offline (no backend needed)"),
    code("""
import pandas as pd, matplotlib.pyplot as plt
df = pd.DataFrame(ss.generate_offline(ticks=TICKS, interval=5))
df["time"] = pd.to_datetime(df["timestamp"], unit="s")
display(df.head())
display(df.groupby("device_id")[["temperature_c", "humidity_pct", "battery_pct", "vibration_mm_s", "supply_voltage_v"]].describe().round(2).T.head(20))
# Simulator-side anomaly flags (ground truth per device and reading)
display(df[df.anomaly_flag].groupby(["device_id", "anomaly_type"]).size().rename("flagged_readings").to_frame())
print(f"Anomaly flag rate: {df.anomaly_flag.mean():.1%}")
df.to_csv("sample_sensor_data.csv", index=False)
print("Saved sample_sensor_data.csv with", len(df), "rows")
"""),
    code("""
fig, axes = plt.subplots(2, 2, figsize=(14, 8), sharex=True)
for dev in ["CLD-C01", "CLD-C02"]:
    d = df[df.device_id == dev]; axes[0, 0].plot(d.time, d.temperature_c, label=dev)
axes[0, 0].axhline(8, ls="--", c="grey"); axes[0, 0].set_title("Cold room temperature (HVAC failure)"); axes[0, 0].legend()
d = df[df.device_id == "MTR-D02"]; axes[0, 1].plot(d.time, d.vibration_mm_s); axes[0, 1].axhline(7.1, ls="--", c="grey")
axes[0, 1].set_title("MTR-D02 vibration mm/s (bearing wear)")
d = df[df.device_id == "ENV-A02"]; axes[1, 0].plot(d.time, d.battery_pct); axes[1, 0].set_title("ENV-A02 battery % (failing cell)")
d = df[df.device_id == "PWR-E01"]; axes[1, 1].plot(d.time, d.supply_voltage_v); axes[1, 1].set_title("PWR-E01 supply V (surge / brown-out)")
plt.tight_layout(); plt.show()
"""),
    md("## 4. Stream live telemetry to the backend"),
    code("""
import requests
from getpass import getpass
from urllib.parse import urlparse

BASE_URL = BASE_URL.strip().rstrip("/")
endpoint = urlparse(BASE_URL)
if endpoint.scheme != "https" or not endpoint.hostname or "YOUR-TUNNEL" in BASE_URL:
    raise ValueError("Set BASE_URL to your demo backend's HTTPS URL in section 1.")
health = requests.get(f"{BASE_URL}/api/health", timeout=15)
health.raise_for_status()
print(health.json())
ADMIN_TOKEN = getpass("Backend admin token: ").strip()
if not ADMIN_TOKEN or ADMIN_TOKEN == "change-me-admin-token":
    raise ValueError("Use a unique admin token for the reachable demo backend.")
"""),
    code("""
sim = ss.Simulator(BASE_URL, ADMIN_TOKEN, interval=INTERVAL_SECONDS)
sim.register_all()          # provisions each device and receives its API key + HMAC secret
sim.run(TICKS)              # open the dashboard at BASE_URL while this runs
"""),
    md("## 5. What did the backend say?"),
    code("""
log = pd.DataFrame(sim.log)
if log.empty:
    raise RuntimeError("No telemetry was sent. Check that the simulated devices can be provisioned.")
display(log.groupby(["_label", "_http"]).size().rename("messages").to_frame())
display(log[log._findings.astype(bool) & (log._findings != "")][["device_id", "_label", "_http", "_findings"]].drop_duplicates("_findings").head(30))
log.to_csv("sent_telemetry_log.csv", index=False)
"""),
    code("""
# How well did the backend detect what the simulator injected?
# Compare against accepted readings and explicit gateway rejections.
scored = log[log._http.isin([200, 401, 403, 422, 423])].copy()
print(f"Scored {len(scored)} of {len(log)} messages.")
scored["_detected"] = scored._anomaly.eq(True) | scored._http.isin([401, 403, 422, 423])
tp = int((scored._truth_flag & scored._detected).sum()); fp = int((~scored._truth_flag & scored._detected).sum())
fn = int((scored._truth_flag & ~scored._detected).sum())
print(f"precision {tp / max(tp + fp, 1):.2f}  recall {tp / max(tp + fn, 1):.2f}  (TP={tp} FP={fp} FN={fn})")
display(scored[scored._truth_flag].groupby("_truth_type")._detected.mean().rename("detection_rate").to_frame())
"""),
    code("""
ADMIN = {"X-Admin-Token": ADMIN_TOKEN}
def read_api(path):
    response = requests.get(f"{BASE_URL}{path}", headers=ADMIN, timeout=15)
    response.raise_for_status()
    return response.json()

summary = read_api("/api/summary")
print({k: summary[k] for k in ("avg_health", "open_alerts", "failed_auth_1h", "anomaly_rate_15m", "agent_mode")})
alerts = pd.DataFrame(read_api("/api/alerts?status=open"))
display(alerts.reindex(columns=["severity", "device_id", "category", "title", "occurrences"]))
"""),
    md("## 6. Ask the CrewAI agents for an incident report"),
    code("""
import time

started = requests.post(f"{BASE_URL}/api/agents/run?wait=false", headers=ADMIN, timeout=15)
if started.status_code == 409:
    run_id = read_api("/api/agents/runs?limit=1")[0]["id"]
    print(f"Following agent run {run_id} already in progress.")
else:
    started.raise_for_status()
    run_id = started.json()["id"]
    print(f"Started agent run {run_id}.")

deadline = time.monotonic() + 1800
while True:
    run = read_api(f"/api/agents/runs/{run_id}")
    if run["status"] != "running":
        break
    if time.monotonic() >= deadline:
        raise TimeoutError(f"Agent run {run_id} is still running. Check its report on the dashboard.")
    time.sleep(5)

if run["status"] != "completed":
    raise RuntimeError(f"Agent run {run_id} ended as {run['status']}. Check the dashboard for details.")
report = run["report"]
print("Mode:", run["mode"], "| Risk:", report.get("risk_level")); print(report.get("summary"))
if report.get("note"):
    print(report["note"])
for section in ("health_findings", "anomaly_findings", "security_findings", "maintenance_findings"):
    print("\\n" + section.upper()); [print(" -", f) for f in report.get(section, [])]
display(pd.DataFrame(report.get("actions", [])))
"""),
]

nb = {"cells": cells, "metadata": {"colab": {"provenance": []}, "kernelspec": {"name": "python3", "display_name": "Python 3"},
                                   "language_info": {"name": "python"}}, "nbformat": 4, "nbformat_minor": 0}
(HERE / "colab_sensor_simulator.ipynb").write_text(json.dumps(nb, indent=1), encoding="utf-8", newline="\n")
print("Wrote colab_sensor_simulator.ipynb")
