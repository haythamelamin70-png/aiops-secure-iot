"""Device authentication: API key + HMAC-SHA256 request signing + replay protection.

A device signs every telemetry request:

    signature = hex(HMAC_SHA256(signing_secret, f"{timestamp}.{nonce}.{raw_body}"))

and sends the headers  X-Device-Id, X-API-Key, X-Timestamp, X-Nonce, X-Signature.
The server checks, in order: device known -> not revoked, source not locked -> key valid and
not expired -> clock skew -> nonce never seen (replay) -> signature (integrity).
Every attempt is written to auth_events and the authentication_status row is updated.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import config
from .models import AuthEvent, AuthStatus, Device, SeenNonce, utcnow


def hash_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode()).hexdigest()


def sign(secret: str, timestamp: str, nonce: str, body: bytes) -> str:
    msg = f"{timestamp}.{nonce}.".encode() + body
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def _equal(a: str, b: str) -> bool:
    """Constant-time comparison; bytes, because compare_digest raises on non-ASCII str."""
    return hmac.compare_digest(a.encode(), b.encode())


def issue_credentials(db: Session, device: Device) -> dict:
    """Create or rotate a device's credentials. Returns the plaintext values once."""
    api_key = "dk_" + secrets.token_urlsafe(24)
    signing_secret = secrets.token_hex(32)
    now = utcnow()
    auth = device.auth
    if auth is None:
        auth = AuthStatus(device_id=device.device_id, api_key_hash="", signing_secret="")
        db.add(auth)
        device.auth = auth
    auth.api_key_hash = hash_key(api_key)
    auth.signing_secret = signing_secret
    auth.auth_state = "pending"
    auth.key_issued_at = now
    auth.key_expires_at = now + timedelta(days=config.KEY_TTL_DAYS)
    auth.consecutive_failures = 0
    auth.locked_until = None
    return {"device_id": device.device_id, "api_key": api_key, "signing_secret": signing_secret,
            "key_expires_at": auth.key_expires_at.isoformat()}


@dataclass
class AuthResult:
    ok: bool
    reason: str
    device: Device | None = None
    security_alert: tuple[str, str, str] | None = None  # (severity, title, message)


def record_event(db: Session, device_id: str, ip: str, ok: bool, reason: str) -> None:
    db.add(AuthEvent(device_id=device_id[:64], source_ip=ip, success=ok, reason=reason))


def _source_failures(db: Session, auth: AuthStatus, source_ip: str, now: datetime) -> int:
    """Failed attempts by this source on this device in the lockout window, since the source's last
    success and since the credentials were issued. The lock is per source: anyone can read a device
    id, so a stranger's wrong guesses must never shut out the genuine device."""
    since = max(now - timedelta(minutes=config.LOCKOUT_MINUTES), auth.key_issued_at)
    mine = (AuthEvent.device_id == auth.device_id, AuthEvent.source_ip == source_ip)
    last_ok = db.scalar(select(func.max(AuthEvent.timestamp)).where(
        *mine, AuthEvent.success.is_(True), AuthEvent.reason == "ok", AuthEvent.timestamp >= since))
    return db.scalar(select(func.count()).select_from(AuthEvent).where(
        *mine, AuthEvent.success.is_(False), AuthEvent.reason != "locked",
        AuthEvent.timestamp >= (last_ok or since))) or 0


def authenticate(db: Session, *, device_id: str, api_key: str, timestamp: str, nonce: str,
                 signature: str, body: bytes, source_ip: str) -> AuthResult:
    now = utcnow()
    device = db.scalar(select(Device).where(Device.device_id == device_id)) if device_id else None

    if device is None or device.auth is None:
        record_event(db, device_id or "<missing>", source_ip, False, "unknown_device")
        return AuthResult(False, "unknown_device", None, (
            "critical", "Rogue / unregistered device",
            f"Telemetry received from unregistered device id '{device_id[:64]}' (source {source_ip}). "
            "Possible rogue device or spoofing attempt."))

    auth = device.auth

    def fail(reason: str, severity: str, title: str, message: str) -> AuthResult:
        auth.total_failures += 1
        auth.consecutive_failures += 1
        auth.last_auth_at = now
        auth.last_auth_result = reason
        auth.last_source_ip = source_ip
        if auth.auth_state != "revoked":
            auth.auth_state = "expired" if reason == "key_expired" else "failed"
        # Brute force / credential stuffing: many failures in a short window, even when the
        # genuine device keeps authenticating successfully in between.
        window_start = now - timedelta(minutes=5)
        recent = db.scalar(select(func.count()).select_from(AuthEvent).where(
            AuthEvent.device_id == device_id, AuthEvent.success.is_(False),
            AuthEvent.timestamp >= window_start)) or 0
        if recent + 1 >= config.LOCKOUT_THRESHOLD:
            severity, title = "critical", "Brute-force / credential stuffing attack"
            message += (f" {recent + 1} failed attempts against {device_id} in the last 5 minutes "
                        f"(source {source_ip}).")
        from_source = _source_failures(db, auth, source_ip, now) + 1
        if from_source >= config.LOCKOUT_THRESHOLD and auth.auth_state != "revoked":
            auth.auth_state = "locked"
            auth.locked_until = now + timedelta(minutes=config.LOCKOUT_MINUTES)
            severity, title = "critical", "Device locked after repeated auth failures"
            message += (f" Requests for this device from {source_ip} are blocked for up to "
                        f"{config.LOCKOUT_MINUTES} min after {from_source} failures (possible brute force).")
        record_event(db, device_id, source_ip, False, reason)
        return AuthResult(False, reason, device, (severity, title, message))

    if auth.auth_state == "revoked":
        return fail("revoked", "critical", "Revoked device attempted to connect",
                    f"{device_id} has revoked credentials but is still transmitting from {source_ip}.")
    if _source_failures(db, auth, source_ip, now) >= config.LOCKOUT_THRESHOLD:
        record_event(db, device_id, source_ip, False, "locked")
        return AuthResult(False, "locked", device, None)
    if not api_key or not _equal(hash_key(api_key), auth.api_key_hash):
        return fail("invalid_api_key", "warning", "Invalid API key",
                    f"{device_id} presented an invalid API key from {source_ip}.")
    if auth.key_expires_at and auth.key_expires_at < now:
        return fail("key_expired", "warning", "Expired device credentials",
                    f"{device_id} is using an expired key; rotate credentials.")
    try:
        ts = datetime.fromtimestamp(float(timestamp), timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError, OverflowError, OSError):
        return fail("bad_timestamp", "warning", "Malformed request timestamp",
                    f"{device_id} sent a malformed timestamp header.")
    if abs((now - ts).total_seconds()) > config.MAX_CLOCK_SKEW_SECONDS:
        return fail("clock_skew", "warning", "Stale or future-dated request (possible replay)",
                    f"{device_id} request timestamp is {(now - ts).total_seconds():.0f}s off server time.")
    if not 8 <= len(nonce) <= 64:
        return fail("bad_nonce", "warning", "Malformed request nonce",
                    f"{device_id} sent a missing or malformed nonce (8-64 characters required).")

    def replayed() -> AuthResult:
        return fail("replayed_nonce", "critical", "Replay attack detected",
                    f"{device_id} re-sent a previously used nonce from {source_ip}. Message replay blocked.")

    if db.get(SeenNonce, nonce) is not None:
        return replayed()
    expected = sign(auth.signing_secret, timestamp, nonce, body)
    if not signature or not _equal(expected, signature):
        return fail("bad_signature", "critical", "Message integrity failure (tampered payload)",
                    f"HMAC signature mismatch for {device_id}: payload modified in transit or forged.")

    # Success. The primary key on the nonce decides when two copies arrive at the same moment.
    try:
        with db.begin_nested():
            db.add(SeenNonce(nonce=nonce, device_id=device_id))
    except IntegrityError:
        return replayed()
    auth.auth_state = "authenticated"
    auth.last_auth_at = now
    auth.last_auth_result = "ok"
    auth.consecutive_failures = 0
    auth.locked_until = None
    auth.last_nonce = nonce
    auth.last_source_ip = source_ip
    record_event(db, device_id, source_ip, True, "ok")
    return AuthResult(True, "ok", device)


def purge_old_nonces(db: Session) -> None:
    cutoff = utcnow() - timedelta(seconds=config.MAX_CLOCK_SKEW_SECONDS * 2)
    db.execute(delete(SeenNonce).where(SeenNonce.seen_at < cutoff))
