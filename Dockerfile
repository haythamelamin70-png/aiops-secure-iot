# Backend: FastAPI API + CrewAI agents + HTML dashboard

FROM python:3.12-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.lock .
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --upgrade pip \
 && /opt/venv/bin/pip install -r requirements.lock

FROM python:3.12-slim AS runtime
LABEL org.opencontainers.image.title="aiops-iot-backend" \
      org.opencontainers.image.description="AIOps secure IoT monitoring backend (FastAPI + CrewAI)"
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CREWAI_DISABLE_TELEMETRY=true \
    OTEL_SDK_DISABLED=true
RUN useradd --create-home --uid 10001 app
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY backend/ backend/
COPY dashboard/ dashboard/
COPY database/ database/
RUN mkdir -p /app/data && chown -R app:app /app
USER app
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"
# X-Forwarded-For is trusted only from FORWARDED_ALLOW_IPS (uvicorn's default: this container itself).
# deploy/docker-compose.prod.yml opens it up, because there only the Caddy proxy can reach the backend.
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
