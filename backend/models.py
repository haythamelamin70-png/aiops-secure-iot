"""Relational schema: devices, sensor readings, firmware versions, authentication
status, alerts, plus supporting tables for auth events, maintenance
recommendations and agent runs."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, true,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)  # stored as naive UTC


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    device_type: Mapped[str] = mapped_column(String(40))  # env_sensor, cold_chain, motor_monitor, power_monitor
    zone: Mapped[str] = mapped_column(String(60))
    location: Mapped[str] = mapped_column(String(120), default="")
    manufacturer: Mapped[str] = mapped_column(String(80), default="")
    model: Mapped[str] = mapped_column(String(80), default="")
    install_date: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="provisioned")  # online, degraded, offline, quarantined
    current_firmware: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    # Safe operating envelope used by the rule engine
    temp_min: Mapped[float] = mapped_column(Float, default=15.0)
    temp_max: Mapped[float] = mapped_column(Float, default=27.0)
    hum_min: Mapped[float] = mapped_column(Float, default=30.0)
    hum_max: Mapped[float] = mapped_column(Float, default=65.0)
    vibration_max: Mapped[float] = mapped_column(Float, default=7.1)  # mm/s RMS, ISO 10816 zone C/D boundary
    health_score: Mapped[float] = mapped_column(Float, default=100.0)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    auth: Mapped[Optional["AuthStatus"]] = relationship(back_populates="device", uselist=False, cascade="all, delete-orphan")


class FirmwareVersion(Base):
    __tablename__ = "firmware_versions"
    __table_args__ = (UniqueConstraint("device_type", "version", name="uq_fw_type_version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_type: Mapped[str] = mapped_column(String(40), index=True)
    version: Mapped[str] = mapped_column(String(32))
    release_date: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    is_latest: Mapped[bool] = mapped_column(Boolean, default=False)
    is_approved: Mapped[bool] = mapped_column(Boolean, default=True)
    is_vulnerable: Mapped[bool] = mapped_column(Boolean, default=False)
    cve_ids: Mapped[str] = mapped_column(String(255), default="")
    checksum_sha256: Mapped[str] = mapped_column(String(64), default="")
    notes: Mapped[str] = mapped_column(Text, default="")


class AuthStatus(Base):
    """Current authentication/credential state of each device (one row per device)."""
    __tablename__ = "authentication_status"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.device_id", ondelete="CASCADE"), unique=True)
    api_key_hash: Mapped[str] = mapped_column(String(64))       # SHA-256 of the bearer API key
    signing_secret: Mapped[str] = mapped_column(String(128))    # HMAC-SHA256 message-signing secret
    auth_state: Mapped[str] = mapped_column(String(20), default="pending")  # authenticated, failed, locked, revoked, expired
    key_issued_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    key_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_auth_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_auth_result: Mapped[str] = mapped_column(String(40), default="")
    total_failures: Mapped[int] = mapped_column(Integer, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_nonce: Mapped[str] = mapped_column(String(64), default="")
    last_source_ip: Mapped[str] = mapped_column(String(64), default="")

    device: Mapped[Device] = relationship(back_populates="auth")


class AuthEvent(Base):
    """Append-only log of every authentication attempt (audit trail)."""
    __tablename__ = "auth_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(64), index=True)  # may be an unknown/rogue id
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), default="")
    success: Mapped[bool] = mapped_column(Boolean)
    reason: Mapped[str] = mapped_column(String(80))


class SeenNonce(Base):
    """Nonces already used, for replay-attack protection."""
    __tablename__ = "seen_nonces"

    nonce: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(String(64))
    seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class SensorReading(Base):
    __tablename__ = "sensor_readings"
    __table_args__ = (Index("ix_readings_device_time", "device_id", "recorded_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.device_id", ondelete="CASCADE"))
    recorded_at: Mapped[datetime] = mapped_column(DateTime, index=True)   # device clock
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    temperature_c: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    humidity_pct: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    battery_pct: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    battery_voltage_v: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    supply_voltage_v: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    current_a: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    vibration_mm_s: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    rssi_dbm: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    internal_temp_c: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    firmware_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    tamper_flag: Mapped[bool] = mapped_column(Boolean, default=False)
    error_code: Mapped[int] = mapped_column(Integer, default=0)
    trusted: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    anomaly_flag: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    anomaly_reasons: Mapped[str] = mapped_column(Text, default="")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    severity: Mapped[str] = mapped_column(String(10))  # info, warning, critical
    category: Mapped[str] = mapped_column(String(20))  # environmental, equipment, power, security, firmware, connectivity, anomaly
    title: Mapped[str] = mapped_column(String(160))
    message: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(40), default="rule-engine")
    status: Mapped[str] = mapped_column(String(15), default="open", index=True)  # open, acknowledged, resolved
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    recommended_action: Mapped[str] = mapped_column(Text, default="")


class MaintenanceRecommendation(Base):
    __tablename__ = "maintenance_recommendations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    priority: Mapped[str] = mapped_column(String(10))  # low, medium, high, urgent
    action: Mapped[str] = mapped_column(String(200))
    reason: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(40), default="rule-engine")
    status: Mapped[str] = mapped_column(String(15), default="pending")  # pending, scheduled, done


class ApprovalRequest(Base):
    """An action an agent wants to take, waiting for a person (human in the loop). Also the audit trail."""
    __tablename__ = "approval_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    requested_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)  # last time an agent asked
    action: Mapped[str] = mapped_column(String(20))  # quarantine
    device_id: Mapped[str] = mapped_column(String(64), index=True)
    reason: Mapped[str] = mapped_column(Text)
    evidence: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(15), default="pending", index=True)  # pending, approved, rejected, expired
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    decided_from: Mapped[str] = mapped_column(String(64), default="")  # address; the admin token is shared, so no name
    decision_note: Mapped[str] = mapped_column(Text, default="")


class AgentRun(Base):
    __tablename__ = "agent_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    mode: Mapped[str] = mapped_column(String(20))  # crewai, rules
    trigger: Mapped[str] = mapped_column(String(20), default="manual")  # manual, scheduled
    status: Mapped[str] = mapped_column(String(15), default="running")
    risk_level: Mapped[str] = mapped_column(String(10), default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    report: Mapped[str] = mapped_column(Text, default="")  # JSON / markdown report from the crew
    error: Mapped[str] = mapped_column(Text, default="")


class AgentModelAttempt(Base):
    """Durable reservation for one external model crew run, including failed attempts."""
    __tablename__ = "agent_model_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("agent_runs.id", ondelete="CASCADE"), unique=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class DashboardCredential(Base):
    """Hashed browser sessions and one-use login grants; no raw secrets at rest."""
    __tablename__ = "dashboard_credentials"
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(12))
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)


class OperatorNote(Base):
    __tablename__ = "operator_notes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    kind: Mapped[str] = mapped_column(String(12))
    text: Mapped[str] = mapped_column(Text)
    rating: Mapped[str] = mapped_column(String(12), default="")
    run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)


class AssistantAttempt(Base):
    __tablename__ = "assistant_attempts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class LearningDecision(Base):
    """Human-approved predefined review focus; never arbitrary instructions or model updates."""
    __tablename__ = "learning_decisions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    feedback_id: Mapped[int] = mapped_column(Integer, unique=True)
    focus: Mapped[str] = mapped_column(String(24))


class IoTObservation(Base):
    """Pseudonymous, unverified LAN advertisement observed by an authenticated gateway."""
    __tablename__ = "iot_observations"
    __table_args__ = (UniqueConstraint("gateway_id", "fingerprint", "protocol", name="uq_iot_observation"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    gateway_id: Mapped[str] = mapped_column(ForeignKey("devices.device_id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    protocol: Mapped[str] = mapped_column(String(12))
    service_hint: Mapped[str] = mapped_column(String(24))
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    sightings: Mapped[int] = mapped_column(Integer, default=1)
    review_status: Mapped[str] = mapped_column(String(12), default="pending")
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
