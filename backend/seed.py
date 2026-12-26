"""Creates the schema and seeds the firmware catalog and warehouse device fleet.

Run directly:  python -m backend.seed        (add --reset to drop all tables first)
"""
from __future__ import annotations

import hashlib
import sys
from datetime import datetime

from sqlalchemy import inspect, select, text

from .database import Base, engine, session_scope
from .models import Device, FirmwareVersion

FIRMWARE = [
    # device_type, version, release, latest, approved, vulnerable, cves, notes
    ("env_sensor", "2.1.0", "2025-03-01", False, True, True, "CVE-2025-31337", "TLS cert validation bypass"),
    ("env_sensor", "2.3.0", "2025-11-10", False, True, False, "", "Stable"),
    ("env_sensor", "2.4.1", "2026-09-02", True, True, False, "", "Current release"),
    ("cold_chain", "1.8.2", "2025-06-12", False, True, True, "CVE-2025-40021", "Hard-coded debug credentials"),
    ("cold_chain", "1.9.0", "2026-08-20", True, True, False, "", "Current release"),
    ("motor_monitor", "3.0.4", "2025-12-01", False, True, False, "", "Stable"),
    ("motor_monitor", "3.1.0", "2026-10-05", True, True, False, "", "Current release, FFT improvements"),
    ("power_monitor", "1.2.0", "2025-09-15", False, True, True, "CVE-2026-10442", "Buffer overflow in Modbus parser"),
    ("power_monitor", "1.3.2", "2026-07-30", True, True, False, "", "Current release"),
]

# device_id, name, type, zone, location, model, temp range, hum range, vibration max, firmware
DEVICES = [
    ("ENV-A01", "Ambient Sensor A1", "env_sensor", "Zone A - Dry Goods", "Aisle 3, rack 2", "EnviroSense T200", (15, 27), (30, 60), 7.1, "2.4.1"),
    ("ENV-A02", "Ambient Sensor A2", "env_sensor", "Zone A - Dry Goods", "Aisle 7, rack 5", "EnviroSense T200", (15, 27), (30, 60), 7.1, "2.4.1"),
    ("ENV-B01", "Ambient Sensor B1", "env_sensor", "Zone B - Electronics", "Bay 1", "EnviroSense T200", (18, 25), (35, 50), 7.1, "2.3.0"),
    ("ENV-B02", "Ambient Sensor B2", "env_sensor", "Zone B - Electronics", "Bay 4", "EnviroSense T200", (18, 25), (35, 50), 7.1, "2.1.0"),
    ("CLD-C01", "Cold Room Probe C1", "cold_chain", "Zone C - Cold Storage", "Cold room 1", "FrostGuard CX", (2, 8), (60, 90), 7.1, "1.9.0"),
    ("CLD-C02", "Cold Room Probe C2", "cold_chain", "Zone C - Cold Storage", "Cold room 1", "FrostGuard CX", (2, 8), (60, 90), 7.1, "1.9.0"),
    ("CLD-C03", "Freezer Probe C3", "cold_chain", "Zone C - Cold Storage", "Freezer 2", "FrostGuard CX", (-25, -15), (40, 90), 7.1, "1.8.2"),
    ("MTR-D01", "Conveyor Motor 1", "motor_monitor", "Zone D - Loading Dock", "Conveyor line 1", "VibraTrack M3", (5, 45), (20, 80), 7.1, "3.1.0"),
    ("MTR-D02", "Compressor Motor 2", "motor_monitor", "Zone C - Cold Storage", "Compressor room", "VibraTrack M3", (5, 45), (20, 80), 7.1, "3.0.4"),
    ("MTR-D03", "Dock Door Motor 3", "motor_monitor", "Zone D - Loading Dock", "Dock door 4", "VibraTrack M3", (0, 45), (20, 85), 7.1, "3.1.0"),
    ("PWR-E01", "Main Distribution Board", "power_monitor", "Zone E - Electrical Room", "MDB-1", "GridWatch P5", (10, 35), (20, 60), 7.1, "1.3.2"),
    ("PWR-E02", "UPS Monitor", "power_monitor", "Zone E - Electrical Room", "UPS-2", "GridWatch P5", (10, 35), (20, 60), 7.1, "1.2.0"),
]

MANUFACTURER = {"env_sensor": "Acme Sensing", "cold_chain": "PolarTech", "motor_monitor": "Kinetix",
                "power_monitor": "VoltWorks"}


def init_db(reset: bool = False) -> None:
    from . import models  # noqa: F401  - register tables
    if reset:
        Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    # Add the trust flag to existing installations without dropping any data.
    with engine.begin() as conn:
        if "trusted" not in {c["name"] for c in inspect(conn).get_columns("sensor_readings")}:
            conn.execute(text("ALTER TABLE sensor_readings ADD COLUMN trusted BOOLEAN NOT NULL DEFAULT TRUE"))
            # Historical provenance is unknown: mark current quarantines conservatively.
            conn.execute(text("UPDATE sensor_readings SET trusted = FALSE WHERE device_id IN "
                              "(SELECT device_id FROM devices WHERE status = 'quarantined')"))
    with session_scope() as db:
        if not db.scalar(select(FirmwareVersion).limit(1)):
            for t, v, rel, latest, appr, vuln, cves, notes in FIRMWARE:
                db.add(FirmwareVersion(
                    device_type=t, version=v, release_date=datetime.fromisoformat(rel), is_latest=latest,
                    is_approved=appr, is_vulnerable=vuln, cve_ids=cves, notes=notes,
                    checksum_sha256=hashlib.sha256(f"{t}-{v}".encode()).hexdigest()))
        if not db.scalar(select(Device).limit(1)):
            for did, name, t, zone, loc, model, (tmin, tmax), (hmin, hmax), vmax, fw in DEVICES:
                db.add(Device(device_id=did, name=name, device_type=t, zone=zone, location=loc,
                              manufacturer=MANUFACTURER[t], model=model, install_date=datetime(2025, 1, 15),
                              temp_min=tmin, temp_max=tmax, hum_min=hmin, hum_max=hmax, vibration_max=vmax,
                              current_firmware=fw, status="provisioned"))


if __name__ == "__main__":
    init_db(reset="--reset" in sys.argv)
    print("Database initialised.")
