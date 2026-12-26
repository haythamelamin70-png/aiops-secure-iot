"""IoT warehouse sensor simulator.

Simulates the electronics of 12 warehouse devices (environment sensors, cold-chain
probes, motor vibration monitors, power monitors), signs every message with
HMAC-SHA256 and sends it to the backend API. A timeline of fault and attack
scenarios is injected so the AIOps agents have something to find.

Usage (local):
    python simulator/sensor_simulator.py --url http://localhost:8000 --admin-token change-me-admin-token
The same code is embedded in simulator/colab_sensor_simulator.ipynb for Google Colab.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import math
import random
import secrets
import sys
import time
from dataclasses import dataclass, field

import requests

# ----------------------------------------------------------------------------- fleet
FLEET = [
    # device_id, type, zone, base temp, base humidity, firmware
    ("ENV-A01", "env_sensor", "Zone A - Dry Goods", 21.0, 45.0, "2.4.1"),
    ("ENV-A02", "env_sensor", "Zone A - Dry Goods", 21.5, 47.0, "2.4.1"),
    ("ENV-B01", "env_sensor", "Zone B - Electronics", 21.0, 42.0, "2.3.0"),
    ("ENV-B02", "env_sensor", "Zone B - Electronics", 21.2, 43.0, "2.1.0"),
    ("CLD-C01", "cold_chain", "Zone C - Cold Storage", 4.5, 75.0, "1.9.0"),
    ("CLD-C02", "cold_chain", "Zone C - Cold Storage", 4.8, 76.0, "1.9.0"),
    ("CLD-C03", "cold_chain", "Zone C - Cold Storage", -19.0, 65.0, "1.8.2"),
    ("MTR-D01", "motor_monitor", "Zone D - Loading Dock", 24.0, 50.0, "3.1.0"),
    ("MTR-D02", "motor_monitor", "Zone C - Cold Storage", 22.0, 55.0, "3.0.4"),
    ("MTR-D03", "motor_monitor", "Zone D - Loading Dock", 18.0, 60.0, "3.1.0"),
    ("PWR-E01", "power_monitor", "Zone E - Electrical Room", 26.0, 35.0, "1.3.2"),
    ("PWR-E02", "power_monitor", "Zone E - Electrical Room", 25.0, 36.0, "1.2.0"),
]

# Scenario timeline: name -> (start tick, duration ticks). Ticks before ~20 build the baseline.
SCENARIOS = {
    "battery_drain":      (15, 60),   # ENV-A02 battery collapses (failing cell)
    "bearing_wear":       (20, 80),   # MTR-D02 vibration rises steadily
    "hvac_failure":       (30, 30),   # CLD-C01 + CLD-C02 warm up together (correlated)
    "stuck_sensor":       (35, 20),   # ENV-B01 flat-lines
    "brute_force":        (40, 8),    # wrong API keys against CLD-C03
    "power_surge":        (45, 4),    # PWR-E01 over-voltage then brown-out
    "replay_attack":      (50, 3),    # captured message resent
    "payload_tamper":     (55, 3),    # body modified after signing (MITM)
    "rogue_device":       (60, 5),    # unregistered ENV-X99 transmits
    "physical_tamper":    (65, 3),    # ENV-A01 enclosure opened
    "firmware_downgrade": (70, 3),    # MTR-D03 rolls back to 3.0.4
    "malicious_firmware": (75, 3),    # ENV-B02 reports unapproved image
    "data_spoofing":      (80, 3),    # PWR-E02 impossible values
}

# Which devices each payload-level scenario modifies (network attacks are flagged in send()).
SCENARIO_DEVICES = {
    "battery_drain": ("ENV-A02",), "bearing_wear": ("MTR-D02",), "hvac_failure": ("CLD-C01", "CLD-C02"),
    "stuck_sensor": ("ENV-B01",), "power_surge": ("PWR-E01",), "physical_tamper": ("ENV-A01",),
    "firmware_downgrade": ("MTR-D03",), "malicious_firmware": ("ENV-B02",), "data_spoofing": ("PWR-E02",),
}

NOMINAL_V = {"env_sensor": 3.3, "cold_chain": 3.3, "motor_monitor": 24.0, "power_monitor": 230.0}


@dataclass
class SimDevice:
    device_id: str
    device_type: str
    zone: str
    base_temp: float
    base_hum: float
    firmware: str
    api_key: str = ""
    secret: str = ""
    battery: float = field(init=False)
    vib_base: float = field(init=False)
    frozen: dict | None = None
    drain_per_hour: float = field(init=False)
    last_t: float = field(default_factory=time.time)
    # Ground-truth anomaly flag for the last reading (simulator side). Kept OUT of the
    # transmitted payload so the backend has to detect anomalies on its own.
    truth: list = field(default_factory=list)
    scenarios: dict = field(default_factory=lambda: SCENARIOS.copy())

    def __post_init__(self):
        # The same device always starts with the same normal values. New random ones after every restart
        # of the simulator looked like faults: false vibration alerts and "battery nearly empty" forecasts.
        own = random.Random(self.device_id)
        self.vib_base = own.uniform(1.2, 2.5)
        self.battery = own.uniform(55, 98)
        self.drain_per_hour = own.uniform(0.2, 0.6)

    def reading(self, tick: int, active: set[str], now: float | None = None) -> dict:
        t = now if now is not None else time.time()
        diurnal = 0.8 * math.sin(2 * math.pi * (t % 3600) / 3600)
        temp = self.base_temp + diurnal + random.gauss(0, 0.15)
        hum = self.base_hum - diurnal * 1.5 + random.gauss(0, 0.6)
        if self.device_type == "cold_chain":  # compressor duty cycle: sawtooth +/- 0.6 C
            temp = self.base_temp + 0.6 * (((tick % 12) / 6) - 1) + random.gauss(0, 0.1)
        # electronics: Li-ion 1S pack 3.0-4.2 V, self-discharge + radio load ~0.2-0.6 %/hour
        self.battery = max(0.0, self.battery - max(t - self.last_t, 0) / 3600 * self.drain_per_hour)
        self.last_t = t
        r = {
            "device_id": self.device_id,
            "timestamp": t,
            "temperature_c": round(temp, 2),
            "humidity_pct": round(min(max(hum, 0), 100), 2),
            "battery_pct": round(self.battery, 2),
            "battery_voltage_v": round(3.0 + 1.2 * self.battery / 100 + random.gauss(0, 0.005), 3),
            "supply_voltage_v": round(NOMINAL_V[self.device_type] * (1 + random.gauss(0, 0.008)), 3),
            "rssi_dbm": round(random.gauss(-62, 4), 1),
            "internal_temp_c": round(max(temp, 15) + 9 + random.gauss(0, 0.5), 2),
            "firmware_version": self.firmware,
            "tamper_flag": False,
            "error_code": 0,
        }
        if self.device_type == "motor_monitor":
            r["vibration_mm_s"] = round(abs(self.vib_base + random.gauss(0, 0.15)), 3)
            r["current_a"] = round(5.0 + random.gauss(0, 0.2), 3)
        if self.device_type == "power_monitor":
            r["current_a"] = round(42 + 6 * math.sin(t / 300) + random.gauss(0, 1.0), 2)
            r["battery_pct"] = r["battery_voltage_v"] = None  # mains powered

        self.truth = self._inject(r, tick, active)
        return r

    def _inject(self, r: dict, tick: int, active: set[str]) -> list[str]:
        """Apply active fault scenarios to this device; return the ones that affected it."""
        d = self.device_id
        hit = [name for name, devs in SCENARIO_DEVICES.items() if name in active and d in devs]
        if "battery_drain" in active and d == "ENV-A02":
            self.battery = max(0.0, self.battery - 2.5)
            r["battery_pct"] = round(self.battery, 2)
            r["battery_voltage_v"] = round(3.0 + 1.2 * self.battery / 100, 3)
        if "bearing_wear" in active and d == "MTR-D02":
            start = self.scenarios["bearing_wear"][0]
            r["vibration_mm_s"] = round(self.vib_base + 0.12 * (tick - start) + random.gauss(0, 0.2), 3)
            r["current_a"] = round(r["current_a"] + 0.02 * (tick - start), 3)
            r["internal_temp_c"] = round(r["internal_temp_c"] + 0.1 * (tick - start), 2)
        if "hvac_failure" in active and d in ("CLD-C01", "CLD-C02"):
            start = self.scenarios["hvac_failure"][0]
            r["temperature_c"] = round(self.base_temp + 0.45 * (tick - start) + random.gauss(0, 0.1), 2)
            r["humidity_pct"] = round(min(self.base_hum + 0.3 * (tick - start), 100), 2)
        if "stuck_sensor" in active and d == "ENV-B01":
            if self.frozen is None:
                self.frozen = {"temperature_c": r["temperature_c"], "humidity_pct": r["humidity_pct"]}
            r.update(self.frozen)
        elif d == "ENV-B01":
            self.frozen = None
        if "power_surge" in active and d == "PWR-E01":
            start = self.scenarios["power_surge"][0]
            r["supply_voltage_v"] = 285.0 if tick - start < 2 else 182.0
            r["error_code"] = 31
        if "physical_tamper" in active and d == "ENV-A01":
            r["tamper_flag"] = True
        if "firmware_downgrade" in active and d == "MTR-D03":
            r["firmware_version"] = "3.0.4"
        if "malicious_firmware" in active and d == "ENV-B02":
            r["firmware_version"] = "2.4.1-custom"
        if "data_spoofing" in active and d == "PWR-E02":
            r["humidity_pct"] = 140.0
            r["temperature_c"] = 120.0
        return hit


def sign(secret: str, ts: str, nonce: str, body: bytes) -> str:
    return hmac.new(secret.encode(), f"{ts}.{nonce}.".encode() + body, hashlib.sha256).hexdigest()


class Simulator:
    def __init__(self, base_url: str, admin_token: str, interval: float = 5.0, verbose: bool = True,
                 scenarios: dict | None = None):
        self.url = base_url.rstrip("/")
        self.admin_token = admin_token
        self.interval = interval
        self.verbose = verbose
        self.scenarios = dict(SCENARIOS if scenarios is None else scenarios)
        self.devices = [SimDevice(*row, scenarios=self.scenarios) for row in FLEET]
        self.http = requests.Session()
        self.log: list[dict] = []  # everything sent, for analysis in the notebook
        self._captured: tuple | None = None
        self._printed: set = set()  # avoid re-printing identical findings every tick

    # -- provisioning ----------------------------------------------------------
    def register_all(self) -> None:
        active = []
        for d in self.devices:
            resp = self.http.post(f"{self.url}/api/v1/devices/register",
                                  json={"device_id": d.device_id, "device_type": d.device_type, "zone": d.zone},
                                  headers={"X-Admin-Token": self.admin_token}, timeout=15)
            if resp.status_code == 409:  # an operator revoked it: respect that decision
                print(f"{d.device_id} is revoked; skipping it.")
                continue
            resp.raise_for_status()
            creds = resp.json()
            d.api_key, d.secret = creds["api_key"], creds["signing_secret"]
            active.append(d)
        self.devices = active
        print(f"Registered {len(self.devices)} devices with fresh credentials.")

    # -- transport -------------------------------------------------------------
    def _headers(self, device_id, api_key, secret, body):
        ts, nonce = f"{time.time():.3f}", secrets.token_hex(16)
        return {"Content-Type": "application/json", "X-Device-Id": device_id, "X-API-Key": api_key,
                "X-Timestamp": ts, "X-Nonce": nonce, "X-Signature": sign(secret, ts, nonce, body)}

    def send(self, d: SimDevice, payload: dict, *, api_key=None, tamper_after_sign=False, label="normal"):
        body = json.dumps(payload, separators=(",", ":")).encode()
        headers = self._headers(d.device_id, api_key or d.api_key, d.secret, body)
        if tamper_after_sign:
            evil = dict(payload, temperature_c=5.0)  # attacker hides a real temperature excursion
            body = json.dumps(evil, separators=(",", ":")).encode()
        return self._post(headers, body, payload, label)

    def _post(self, headers, body, payload, label):
        try:
            resp = self.http.post(f"{self.url}/api/v1/telemetry", data=body, headers=headers, timeout=15)
            result = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
            code = resp.status_code
        except requests.RequestException as exc:
            code, result = 0, {"error": str(exc)}
        dev = next((x for x in self.devices if x.device_id == payload.get("device_id")), None)
        truth = ([label] if label != "normal" else []) + (list(dev.truth) if dev else [])
        self.log.append({**payload, "_label": label, "_http": code, "_anomaly": result.get("anomaly"),
                         "_truth_flag": bool(truth), "_truth_type": ",".join(dict.fromkeys(truth)) or "normal",
                         "_findings": "; ".join(result.get("findings", []) or [result.get("reason", "")])})
        key = (payload.get("device_id"), tuple(result.get("findings", []) or []))
        changed = key not in self._printed
        self._printed.add(key)
        if self.verbose and (label != "normal" or (result.get("findings") and changed)):
            print(f"  [{label:>18}] {payload.get('device_id')}: HTTP {code} {result.get('reason') or ''}"
                  f"{' | ' + '; '.join(result.get('findings', [])) if result.get('findings') else ''}")
        return code, result

    # -- attacks ---------------------------------------------------------------
    def _attacks(self, tick: int, active: set[str]) -> None:
        by_id = {d.device_id: d for d in self.devices}
        if "brute_force" in active and "CLD-C03" in by_id:
            victim = by_id["CLD-C03"]
            for _ in range(2):
                self.send(victim, victim.reading(tick, set()), api_key="dk_" + secrets.token_urlsafe(24),
                          label="brute_force")
        if "replay_attack" in active and self._captured:
            headers, body, payload = self._captured
            self._post(headers, body, payload, "replay_attack")
        if "payload_tamper" in active and "CLD-C01" in by_id:
            d = by_id["CLD-C01"]
            self.send(d, d.reading(tick, set()), tamper_after_sign=True, label="payload_tamper")
        if "rogue_device" in active:
            rogue = SimDevice("ENV-X99", "env_sensor", "Zone A - Dry Goods", 21, 45, "2.4.1",
                              api_key="dk_stolen_" + secrets.token_hex(8), secret=secrets.token_hex(32))
            self.send(rogue, rogue.reading(tick, set()), label="rogue_device")

    # -- main loop -------------------------------------------------------------
    def active_scenarios(self, tick: int) -> set[str]:
        return {n for n, (start, dur) in self.scenarios.items() if start <= tick < start + dur}

    def run(self, ticks: int = 100) -> None:
        print(f"Streaming telemetry to {self.url} every {self.interval}s for {ticks} ticks "
              f"(~{ticks * self.interval / 60:.1f} min).")
        for tick in range(ticks):
            active = self.active_scenarios(tick)
            started = [n for n in active if self.scenarios[n][0] == tick]
            if started:
                print(f"tick {tick}: >>> scenario started: {', '.join(started)}")
            for d in self.devices:
                payload = d.reading(tick, active)
                body = json.dumps(payload, separators=(",", ":")).encode()
                headers = self._headers(d.device_id, d.api_key, d.secret, body)
                if d.device_id == "ENV-A01" and tick == 10:
                    self._captured = (copy.deepcopy(headers), body, payload)  # attacker sniffs a message
                self._post(headers, body, payload, "normal")
            self._attacks(tick, active)
            if tick % 10 == 0:
                print(f"tick {tick}: sent {len(self.log)} messages")
            time.sleep(self.interval)
        print("Simulation finished.")


def generate_offline(ticks: int = 100, interval: float = 5.0, seed: int = 42) -> list[dict]:
    """Generate the same telemetry stream without a backend (for exploring the data in Colab).
    Timestamps are synthetic, spaced `interval` seconds apart."""
    random.seed(seed)
    devices = [SimDevice(*row) for row in FLEET]
    rows, t_start = [], time.time() - ticks * interval
    for tick in range(ticks):
        active = {n for n, (s, d) in SCENARIOS.items() if s <= tick < s + d}
        for d in devices:
            if tick == 0:
                d.last_t = t_start
            r = d.reading(tick, active, now=t_start + tick * interval)
            r["anomaly_flag"] = bool(d.truth)
            r["anomaly_type"] = ",".join(d.truth) or "normal"
            r["fleet_scenarios"] = ",".join(sorted(active)) or "normal"
            r["tick"] = tick
            rows.append(r)
    return rows


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    import os
    env = os.environ.get
    p.add_argument("--url", default=env("SIM_BACKEND_URL", "http://localhost:8000"))
    p.add_argument("--admin-token", default=env("ADMIN_TOKEN", "change-me-admin-token"))
    p.add_argument("--interval", type=float, default=float(env("SIM_INTERVAL", "5")), help="seconds between ticks")
    p.add_argument("--ticks", type=int, default=int(env("SIM_TICKS", "100")))
    p.add_argument("--cycles", type=int, default=int(env("SIM_CYCLES", "1")),
                   help="how many times to replay the scenario timeline (0 = forever)")
    p.add_argument("--wait", type=int, default=int(env("SIM_WAIT_SECONDS", "0")),
                   help="wait up to N seconds for the backend /api/health before starting")
    p.add_argument("--no-attacks", action="store_true", default=env("SIM_NO_ATTACKS", "") == "1",
                   help="normal operation only")
    p.add_argument("--quiet", action="store_true")
    a = p.parse_args(argv)
    if a.wait:
        deadline = time.time() + a.wait
        while True:
            try:
                if requests.get(f"{a.url.rstrip('/')}/api/health", timeout=3).ok:
                    break
            except requests.RequestException:
                pass
            if time.time() > deadline:
                print(f"Backend {a.url} not healthy after {a.wait}s.", file=sys.stderr)
                return 1
            time.sleep(2)
    cycle = 0
    try:
        while a.cycles == 0 or cycle < a.cycles:
            cycle += 1
            sim = Simulator(a.url, a.admin_token, a.interval, verbose=not a.quiet,
                            scenarios={} if a.no_attacks else None)
            sim.register_all()
            sim.run(a.ticks)
    except KeyboardInterrupt:
        print("Stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
