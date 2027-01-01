"""Browser sessions and short-lived, SSH-issued login links.

The permanent admin credential never leaves the server for this workflow.
Only hashed random credentials are stored; rotating ADMIN_TOKEN revokes them.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from . import config, api_guardrails
from .database import get_db, session_scope
from .models import DashboardCredential, utcnow

COOKIE = "__Host-aiops-session"
SESSION_SECONDS = 8 * 3600
GRANT_SECONDS = 90
router = APIRouter()
VALID = re.compile(r"[A-Za-z0-9_-]{43}")

def _digest(value: str, kind: str) -> str:
    return hmac.new(config.ADMIN_TOKEN.encode(), (kind + ":" + value).encode(), hashlib.sha256).hexdigest()

def _enabled() -> bool:
    return len(config.ADMIN_TOKEN) >= 24 and config.ADMIN_TOKEN not in api_guardrails.DEFAULT_TOKENS

def _key(value: str | None, kind: str) -> str | None:
    if not _enabled() or not value or not VALID.fullmatch(value):
        return None
    return _digest(value, kind)

def _issue(db: Session, kind: str, seconds: int) -> str:
    value = secrets.token_urlsafe(32)
    now = utcnow()
    db.execute(delete(DashboardCredential).where(DashboardCredential.expires_at <= now))
    db.add(DashboardCredential(digest=_digest(value, kind), kind=kind, expires_at=now + timedelta(seconds=seconds)))
    return value

def issue_login() -> str:
    if not _enabled():
        raise RuntimeError("A strong configured admin credential is required")
    with session_scope() as db:
        return _issue(db, "grant", GRANT_SECONDS)

def _same_origin(request: Request) -> bool:
    # The browser's Origin is not inferred from arbitrary proxy headers. Caddy
    # forwards the trusted Host and protocol to the private backend.
    return (request.url.scheme == "https" and
            request.headers.get("origin") == f"https://{request.url.netloc}" and
            request.headers.get("X-AIOps-Session") == "1")

def browser_authorized(request: Request) -> bool:
    if request.url.scheme != "https":
        return False
    # Permit existing dashboard device-control buttons, not provisioning or telemetry.
    if request.url.path.startswith("/api/v1/") and not re.fullmatch(
            r"/api/v1/devices/[A-Za-z0-9_-]{3,64}/(?:revoke|release)", request.url.path):
        return False
    if request.method != "GET" and not _same_origin(request):
        return False
    key = _key(request.cookies.get(COOKIE), "session")
    if not key:
        return False
    with session_scope() as db:
        return db.scalar(select(DashboardCredential.digest).where(
            DashboardCredential.digest == key, DashboardCredential.kind == "session",
            DashboardCredential.expires_at > utcnow())) is not None

class Exchange(BaseModel):
    code: str = Field(min_length=43, max_length=43)

@router.post("/api/session/exchange")
def exchange(payload: Exchange, request: Request, response: Response, db: Session = Depends(get_db)):
    if not _same_origin(request):
        raise HTTPException(403, "Same-origin HTTPS required")
    ip = api_guardrails.client_ip(request)
    if api_guardrails.admin_locked(ip):
        raise HTTPException(429, "Too many invalid sign-in attempts")
    key = _key(payload.code, "grant")
    consumed = db.execute(delete(DashboardCredential).where(
        DashboardCredential.digest == key, DashboardCredential.kind == "grant",
        DashboardCredential.expires_at > utcnow())).rowcount if key else 0
    if consumed != 1:
        db.rollback()
        api_guardrails.record_admin_failure(ip)
        raise HTTPException(401, "Sign-in link expired or already used")
    old = _key(request.cookies.get(COOKIE), "session")
    if old:
        db.execute(delete(DashboardCredential).where(DashboardCredential.digest == old))
    value = _issue(db, "session", SESSION_SECONDS)
    db.commit()
    response.set_cookie(COOKIE, value, max_age=SESSION_SECONDS, secure=True, httponly=True, samesite="strict", path="/")
    return {"status": "signed in"}

@router.post("/api/session/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    if not _same_origin(request):
        raise HTTPException(403, "Same-origin HTTPS required")
    key = _key(request.cookies.get(COOKIE), "session")
    if key:
        db.execute(delete(DashboardCredential).where(DashboardCredential.digest == key))
        db.commit()
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return {"status": "signed out"}

if __name__ == "__main__":
    import sys
    if sys.argv[1:] != ["issue"]:
        raise SystemExit("Usage: python -m backend.dashboard_session issue")
    print(issue_login())
