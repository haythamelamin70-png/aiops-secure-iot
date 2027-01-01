"""API guardrails: rate limiting, request-size limits, admin brute-force lockout,
security headers and production configuration checks."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from . import config

DEFAULT_TOKENS = {"", "change-me-admin-token", "changeme", "admin", "password"}


def check_production_config() -> list[str]:
    """Problems that make the configuration unsafe for production."""
    problems = []
    if config.ADMIN_TOKEN in DEFAULT_TOKENS or len(config.ADMIN_TOKEN) < 24:
        problems.append("ADMIN_TOKEN is empty, a default value or shorter than 24 characters")
    if "*" in config.CORS_ORIGINS:
        problems.append("CORS_ORIGINS is '*' (set it to the dashboard origin)")
    if not config.AGENT_QUARANTINE_NEEDS_APPROVAL:
        problems.append("AGENT_QUARANTINE_NEEDS_APPROVAL=false is unsupported; approval remains mandatory")
    return problems


def enforce_production_config() -> None:
    if config.APP_ENV != "production":
        return
    from .security import encryption_key
    problems = [p for p in check_production_config() if p.startswith("ADMIN_TOKEN")]
    if not config.AGENT_QUARANTINE_NEEDS_APPROVAL:
        problems.append("Agent quarantine must require human approval")
    try:
        if encryption_key() is None:
            problems.append("SIGNING_KEY_ENCRYPTION_KEY is required")
    except ValueError:
        problems.append("SIGNING_KEY_ENCRYPTION_KEY must be 64 hexadecimal characters")
    if problems:
        raise RuntimeError("Refusing to start in production: " + "; ".join(problems))


def client_ip(request: Request) -> str:
    # uvicorn --proxy-headers already resolves X-Forwarded-For from the trusted reverse proxy
    # (Caddy); reading the raw header here would let any client spoof its rate-limit key.
    return request.client.host if request.client else "unknown"


class SlidingWindowLimiter:
    """In-memory per-key sliding-window limiter (single instance deployment)."""

    def __init__(self) -> None:
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: float = 60.0) -> float:
        """Record a hit. Returns 0 when allowed, else seconds until the next slot frees up."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return max(0.1, q[0] + window - now)
            q.append(now)
            if len(self._hits) > 50_000:  # bound memory under a flood of spoofed keys
                for k in [k for k, v in self._hits.items() if not v or v[-1] <= now - window]:
                    del self._hits[k]
            return 0.0

    def count(self, key: str, window: float) -> int:
        now = time.monotonic()
        with self._lock:
            return sum(1 for t in self._hits.get(key, ()) if t > now - window)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowLimiter()
admin_failures = SlidingWindowLimiter()


def admin_locked(ip: str) -> bool:
    return admin_failures.count(ip, 900) >= config.ADMIN_FAIL_LOCK_THRESHOLD


def record_admin_failure(ip: str) -> None:
    admin_failures.hit(ip, 10_000, 900)


class GuardrailMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path, method = request.url.path, request.method
        ip = client_ip(request)

        # 0. A NUL character is never valid input here, and PostgreSQL cannot store or compare it
        if "\x00" in path or "%00" in request.url.query:
            return JSONResponse({"status": "rejected", "reason": "invalid_character"}, status_code=400)

        # 1. Request size limit (telemetry and admin writes are small JSON documents)
        if method in ("POST", "PUT", "PATCH"):
            length = request.headers.get("content-length")
            if length is None and (path.startswith("/api/v1/telemetry") or path == "/api/v1/discovery" or path == "/api/workspace/ask"):
                return JSONResponse({"status": "rejected", "reason": "length_required"}, status_code=411)
            # Only the private multimodal assistant permits a larger, bounded JSON body.
            limit_bytes = max(config.MAX_BODY_BYTES, 180000) if path == "/api/workspace/ask" else config.MAX_BODY_BYTES
            if length is not None and (not length.isdigit() or int(length) > limit_bytes):
                return JSONResponse({"status": "rejected", "reason": "payload_too_large"}, status_code=413)

        # 2. Rate limits per source IP
        if path.startswith("/api/v1/telemetry") or path == "/api/v1/discovery":
            bucket, limit = "telemetry", config.RATE_LIMIT_TELEMETRY_PER_MIN
        elif method != "GET" and path.startswith("/api/"):
            bucket, limit = "admin", config.RATE_LIMIT_ADMIN_PER_MIN
        else:
            bucket, limit = "read", config.RATE_LIMIT_READ_PER_MIN
        wait = limiter.hit(f"{bucket}:{ip}", limit)
        if wait:
            return JSONResponse({"status": "rejected", "reason": "rate_limited"}, status_code=429,
                                headers={"Retry-After": str(int(wait) + 1)})

        response = await call_next(request)

        # 3. Security headers
        h = response.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if path in ("/", "/admin"):
            h.setdefault("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                         "form-action 'none'; media-src 'self' blob:")
        if path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        return response
