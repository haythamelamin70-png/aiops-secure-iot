# IoT sensor simulator: signs and streams telemetry to the backend API.
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN pip install "requests==2.34.2" && useradd --create-home --uid 10001 sim
WORKDIR /app
COPY sensor_simulator.py .
USER sim
# Configured through SIM_BACKEND_URL, ADMIN_TOKEN, SIM_INTERVAL, SIM_TICKS, SIM_CYCLES, SIM_WAIT_SECONDS
ENTRYPOINT ["python", "sensor_simulator.py"]
