"""Central configuration, read from environment variables (or a .env file)."""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)


def _load_dotenv() -> None:
    """Minimal .env loader so the project has no hard dependency on python-dotenv."""
    env_file = BASE_DIR / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()

# CrewAI sends anonymous usage statistics by default; keep them off wherever the project runs.
os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
os.environ.setdefault("OTEL_SDK_DISABLED", "true")


def _int(name: str, default: int) -> int:
    """Whole number from the environment; a blank value (NAME=) means "use the default"."""
    value = os.getenv(name, "").strip()
    return int(value) if value else default


def _on_unless_false(name: str) -> bool:
    """Safety switch: on by default, only an explicit "false" turns it off."""
    return os.getenv(name, "").strip().lower() not in ("0", "false", "no", "off")


# Any SQLAlchemy URL works: SQLite (default), PostgreSQL, MySQL ...
#   postgresql+psycopg://user:pass@localhost:5432/aiops_iot
#   mysql+pymysql://user:pass@localhost:3306/aiops_iot
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{(DATA_DIR / 'aiops_iot.db').as_posix()}")

# Protects admin endpoints (device provisioning, acknowledging alerts, running agents).
# Leave empty to disable the check during local development.
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "change-me-admin-token")

# LLM used by the CrewAI agents (LiteLLM model string). Needs ANTHROPIC_API_KEY.
CREW_LLM_MODEL = os.getenv("CREW_LLM_MODEL", "anthropic/claude-opus-5-5")
# "auto" -> CrewAI when crewai is installed and an API key is set, otherwise the
# built-in rule-based agents. "crewai" forces CrewAI, "rules" forces the fallback.
AGENT_MODE = os.getenv("AGENT_MODE", "auto").lower()
# Seconds between autonomous agent cycles (0 disables the scheduler).
AGENT_INTERVAL_SECONDS = _int("AGENT_INTERVAL_SECONDS", 120)
# Scheduled CrewAI cycles call a paid LLM, so they never run more often than this.
CREW_INTERVAL_SECONDS = _int("CREW_INTERVAL_SECONDS", 900)
# Rolling 24-hour attempted model crew ceiling (0 = rules only, including manual runs).
AGENT_DAILY_CREW_RUN_LIMIT = max(0, min(100, _int("AGENT_DAILY_CREW_RUN_LIMIT", 12)))

# --- Agent guardrails (per agent run)
AGENT_MAX_ALERTS = _int("AGENT_MAX_ALERTS", 15)
AGENT_MAX_RECOMMENDATIONS = _int("AGENT_MAX_RECOMMENDATIONS", 20)
AGENT_MAX_QUARANTINES = _int("AGENT_MAX_QUARANTINES", 3)
# Legacy setting retained for misconfiguration diagnostics only. Agent quarantine always requires approval.
AGENT_QUARANTINE_NEEDS_APPROVAL = _on_unless_false("AGENT_QUARANTINE_NEEDS_APPROVAL")
APPROVAL_EXPIRE_HOURS = _int("APPROVAL_EXPIRE_HOURS", 24)   # unanswered requests lapse without effect (0 = never)
AGENT_MAX_SECONDS = _int("AGENT_MAX_SECONDS", 300)          # per agent
AGENT_MAX_RPM = _int("AGENT_MAX_RPM", 30)                   # LLM requests per minute
AGENT_LLM_TIMEOUT_SECONDS = _int("AGENT_LLM_TIMEOUT_SECONDS", 120)

# --- API guardrails
# "production" refuses to start with a weak/default ADMIN_TOKEN and hides the API docs.
APP_ENV = os.getenv("APP_ENV", "development").lower()
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()]
MAX_BODY_BYTES = _int("MAX_BODY_BYTES", 16384)
RATE_LIMIT_TELEMETRY_PER_MIN = _int("RATE_LIMIT_TELEMETRY_PER_MIN", 3000)  # per source IP (a site gateway may front many devices)
RATE_LIMIT_ADMIN_PER_MIN = _int("RATE_LIMIT_ADMIN_PER_MIN", 60)            # per source IP
RATE_LIMIT_READ_PER_MIN = _int("RATE_LIMIT_READ_PER_MIN", 1200)            # per source IP
ADMIN_FAIL_LOCK_THRESHOLD = _int("ADMIN_FAIL_LOCK_THRESHOLD", 10)          # bad tokens / 15 min

# When true, every GET /api/* endpoint except /api/health also needs the admin token
# (recommended when the dashboard is reachable from the internet).
REQUIRE_AUTH_FOR_READS = APP_ENV == "production" or os.getenv("REQUIRE_AUTH_FOR_READS", "false").lower() in ("1", "true", "yes")
# Separate, persistent 32-byte hex key for authenticated encryption of device credentials.
SIGNING_KEY_ENCRYPTION_KEY = os.getenv("SIGNING_KEY_ENCRYPTION_KEY", "").strip()

# Delete readings, auth events and agent runs older than this many days (0 = keep everything).
DATA_RETENTION_DAYS = _int("DATA_RETENTION_DAYS", 0)

# Close open non-security warnings/infos that have not recurred for this many hours (0 = never).
# Critical, security and firmware alerts always wait for a person.
ALERT_AUTO_RESOLVE_HOURS = _int("ALERT_AUTO_RESOLVE_HOURS", 24)

# Security parameters
MAX_CLOCK_SKEW_SECONDS = _int("MAX_CLOCK_SKEW_SECONDS", 300)
LOCKOUT_THRESHOLD = _int("LOCKOUT_THRESHOLD", 5)
LOCKOUT_MINUTES = _int("LOCKOUT_MINUTES", 10)
KEY_TTL_DAYS = _int("KEY_TTL_DAYS", 90)

# Device is considered offline after this many seconds without telemetry.
OFFLINE_AFTER_SECONDS = _int("OFFLINE_AFTER_SECONDS", 90)
