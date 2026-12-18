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

Colab runs in Google's cloud, so it cannot reach `localhost` on your PC. On the machine running the backend:

```powershell
python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000
cloudflared tunnel --url http://localhost:8000      # or: ngrok http 8000
```

Copy the public `https://....trycloudflare.com` (or ngrok) URL into `BASE_URL` below.
`ADMIN_TOKEN` must match `ADMIN_TOKEN` in the backend's `.env` (it is used only to provision device credentials).
"""),
    code("!pip -q install requests pandas matplotlib"),
    code("""
BASE_URL = "https://YOUR-TUNNEL.trycloudflare.com"   # backend URL (no trailing slash)
ADMIN_TOKEN = "change-me-admin-token"                # must match the backend's ADMIN_TOKEN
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
print(requests.get(f"{BASE_URL}/api/health", timeout=15).json())
"""),
    code("""
sim = ss.Simulator(BASE_URL, ADMIN_TOKEN, interval=INTERVAL_SECONDS)
sim.register_all()          # provisions each device and receives its API key + HMAC secret
sim.run(TICKS)              # open the dashboard at BASE_URL while this runs
"""),
    md("## 5. What did the backend say?"),
    code("""
log = pd.DataFrame(sim.log)
display(log.groupby(["_label", "_http"]).size().rename("messages").to_frame())
display(log[log._findings.astype(bool) & (log._findings != "")][["device_id", "_label", "_http", "_findings"]].drop_duplicates("_findings").head(30))
log.to_csv("sent_telemetry_log.csv", index=False)
"""),
    code("""
# How well did the backend detect what the simulator injected?
# detected = reading flagged as anomalous OR request rejected by the security gateway
log["_detected"] = log._anomaly.fillna(False).astype(bool) | (log._http >= 400)
tp = int((log._truth_flag & log._detected).sum()); fp = int((~log._truth_flag & log._detected).sum())
fn = int((log._truth_flag & ~log._detected).sum())
print(f"precision {tp / max(tp + fp, 1):.2f}  recall {tp / max(tp + fn, 1):.2f}  (TP={tp} FP={fp} FN={fn})")
display(log[log._truth_flag].groupby("_truth_type")._detected.mean().rename("detection_rate").to_frame())
"""),
    code("""
ADMIN = {"X-Admin-Token": ADMIN_TOKEN}
summary = requests.get(f"{BASE_URL}/api/summary", headers=ADMIN, timeout=15).json()
print({k: summary[k] for k in ("avg_health", "open_alerts", "failed_auth_1h", "anomaly_rate_15m", "agent_mode")})
alerts = pd.DataFrame(requests.get(f"{BASE_URL}/api/alerts?status=open", headers=ADMIN, timeout=15).json())
display(alerts[["severity", "device_id", "category", "title", "occurrences"]])
"""),
    md("## 6. Ask the CrewAI agents for an incident report"),
    code("""
run = requests.post(f"{BASE_URL}/api/agents/run", headers={"X-Admin-Token": ADMIN_TOKEN}, timeout=900).json()
report = run["report"]
print("Mode:", run["mode"], "| Risk:", report.get("risk_level")); print(report.get("summary"))
for section in ("health_findings", "anomaly_findings", "security_findings", "maintenance_findings"):
    print("\\n" + section.upper()); [print(" -", f) for f in report.get(section, [])]
display(pd.DataFrame(report.get("actions", [])))
"""),
]

nb = {"cells": cells, "metadata": {"colab": {"provenance": []}, "kernelspec": {"name": "python3", "display_name": "Python 3"},
                                   "language_info": {"name": "python"}}, "nbformat": 4, "nbformat_minor": 0}
(HERE / "colab_sensor_simulator.ipynb").write_text(json.dumps(nb, indent=1), encoding="utf-8")
print("Wrote colab_sensor_simulator.ipynb")
