# AIOps Enabled Secure IoT and Electronics Monitoring System

End-to-end agentic monitoring for warehouse IoT devices: simulated sensors (Google Colab) stream signed telemetry over an
API to a Python backend, a real SQL database stores it, CrewAI agents analyse device health, anomalies and security
breaches, and an HTML dashboard shows system health and alerts.

```
 Google Colab / local                    Python backend (FastAPI)                         Browser
┌──────────────────────┐  HTTPS + HMAC  ┌─────────────────────────────────────────┐    ┌───────────────┐
│ sensor_simulator     │ ─────────────► │ Auth gateway: API key, HMAC-SHA256,     │    │ HTML dashboard│
│ 12 devices:          │  /api/v1/      │ nonce replay check, clock skew, lockout │    │ KPIs, charts, │
│ temp, RH, battery V, │  telemetry     │            │                            │◄───│ alerts, auth, │
│ supply V, current,   │                │ Real-time AIOps rule engine             │REST│ firmware,     │
│ vibration, RSSI,     │                │ (thresholds, robust z-score, flatline,  │    │ agent report  │
│ tamper, firmware     │                │  rate-of-change, power, firmware, ...)  │    └───────────────┘
│ + fault & attack     │                │            │                            │
│   scenarios          │                │   SQL DB (SQLite / PostgreSQL / MySQL)  │
└──────────────────────┘                │            │                            │
                                        │ CrewAI crew (scheduled or on demand)    │
                                        │  Device Health Agent                    │
                                        │  Anomaly Detection Agent                │
                                        │  Cybersecurity Agent                    │
                                        │  Maintenance Agent                      │
                                        │  → Incident Commander → JSON report     │
                                        └─────────────────────────────────────────┘
```

**Delivery pipeline:** GitHub → Actions CI (lint, tests on SQLite + PostgreSQL, Docker smoke test) →
multi-arch images in **OCI Container Registry** → **OCI compute VM** (Terraform) running Docker Compose:
PostgreSQL + backend + Caddy reverse proxy (+ optional continuous simulator).

```
git push main ─► GitHub Actions ─► build amd64/arm64 ─► OCIR ─► ssh deploy.sh <sha> ─► OCI VM
                                                                       ┌───────────────────────────┐
                                                        Internet :80/443 ─► Caddy ─► backend ─► Postgres
                                                                       │            simulator ─┘  │
                                                                       └───────────────────────────┘
```

## Project layout

| Path | Purpose |
|---|---|
| `backend/main.py` | FastAPI app: telemetry ingestion, REST API, dashboard, background loops |
| `backend/models.py` | SQL schema (SQLAlchemy ORM) |
| `backend/security.py` | Device authentication, HMAC verification, replay protection, lockout |
| `backend/detection.py` | AIOps analytics: real-time checks, health score, reports used by the agents |
| `backend/agents/crew.py` | CrewAI agents, tasks and tools |
| `backend/agents/rule_agents.py` | Deterministic fallback agents (same roles) when no LLM key is set |
| `backend/agents/runner.py` | Picks CrewAI or fallback, stores results in `agent_runs` |
| `backend/seed.py` | Creates tables, seeds firmware catalog and the 12-device fleet |
| `simulator/sensor_simulator.py` | Sensor simulator (CLI) |
| `simulator/colab_sensor_simulator.ipynb` | The same simulator as a Google Colab notebook |
| `dashboard/index.html` | Monitoring dashboard (no external dependencies) |
| `database/schema.sql`, `database/sample_queries.sql` | SQL DDL and example queries |
| `tests/` | End-to-end API tests (provisioning, signed telemetry, attacks, agents) |
| `Dockerfile`, `simulator/Dockerfile` | Backend and simulator images (non-root, health-checked) |
| `docker-compose.yml` | Local stack: PostgreSQL + backend + simulator |
| `deploy/` | Production compose file, Caddy reverse proxy, `deploy.sh` used on the OCI VM, `backup.sh` (nightly database backup, newest 7 kept in `/opt/aiops/backups`; installed by `deploy.sh` in build mode), `enable-https.sh`, `copy-backup.ps1` (copies the newest backup to a Windows computer) |
| `infra/terraform/` | OCI infrastructure: VCN, subnet, firewall, OCIR repositories, VM with cloud-init |
| `.github/workflows/` | `ci.yml` (tests, Docker smoke test, rehearsal of the production deployment), `deploy-oci.yml` (manual approval after CI: push to OCIR, deploy to VM) |

## Run with Docker (recommended)

Needs Docker Desktop (Windows: WSL 2 backend).

```powershell
Copy-Item .env.example .env
```

```powershell
docker compose up --build
```

This starts PostgreSQL, the backend (dashboard on http://localhost:8000) and one pass of the simulator
(~3.5 min, all fault and attack scenarios). Replay the scenarios with `docker compose run --rm simulator`.
Set `ANTHROPIC_API_KEY` in `.env` to switch the agents from rule-based to CrewAI + Claude.
Wipe the database with `docker compose down -v`.

## Deploy to Oracle Cloud (OCI)

**Start with [the secure first-deployment checklist](docs/SECURE_DEPLOYMENT.md)** before creating a server or enabling automation.

One-time setup (needs the [OCI CLI config](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/apisigningkey.htm)
in `~/.oci/config` and Terraform ≥ 1.5):

1. In the OCI console create an **auth token** (Profile → Auth tokens); it is the OCIR password.
2. Create a deploy key pair: `ssh-keygen -t ed25519 -f aiops_deploy -N '""'`.
3. `cd infra/terraform`, copy `terraform.tfvars.example` to `terraform.tfvars` and fill it in
   (region, compartment OCID, restricted admin IPv4 CIDR, contents of `aiops_deploy.pub`, OCIR username + token, optional Anthropic key).
4. `terraform init` then `terraform apply`. This creates the VCN, public subnet, security list (22/80/443),
   two private OCIR repositories and an Ubuntu 24.04 VM (default `VM.Standard.A1.Flex`, 2 OCPU / 12 GB,
   Always Free eligible). cloud-init installs Docker, opens ports 80/443 in the host firewall and writes
   `/opt/aiops/.env` with generated PostgreSQL password and admin token.
5. `terraform output` gives `public_ip`, `image_registry` and `dashboard_url`;
   `terraform output -raw admin_token` gives the dashboard admin token.

GitHub setup (Settings → Secrets and variables → Actions):

| Kind | Name | Value |
|---|---|---|
| Secret | `OCIR_REGISTRY` | `terraform output image_registry` (e.g. `uk-london-1.ocir.io/<namespace>`) |
| Secret | `OCIR_USERNAME` | `<namespace>/<oci-username>` |
| Secret | `OCIR_TOKEN` | the auth token |
| Secret | `OCI_VM_HOST` | `terraform output public_ip` |
| Secret | `OCI_VM_SSH_KEY` | contents of the private key `aiops_deploy` |
| Variable | `OCI_DEPLOY_ENABLED` | `true` |

Every push to `main` runs CI but does **not** deploy. After the project owner's approval, run **Deploy to OCI**
(Actions → Deploy to OCI → Run workflow, main branch, type `DEPLOY`). The workflow verifies successful push CI
for the exact commit, builds `linux/amd64` + `linux/arm64` images, pushes them to OCIR, copies `deploy/` to the VM
and runs `deploy.sh <sha>`. Configure required reviewers for the GitHub production environment as an additional safeguard.
Required secret `OCI_VM_HOST_KEY`: the VM's public host key (`cat /etc/ssh/ssh_host_ed25519_key.pub`, first two words),
so the workflow only ever connects to your VM.
For HTTPS, point a DNS name at the VM and set `site_address` (Caddy obtains a certificate automatically). On a running VM in build mode use
`sudo /opt/aiops/app/deploy/enable-https.sh <name> [<old address>]`: it restores the old settings if no certificate arrives. No domain?
`203-0-113-7.sslip.io` is a free name for the address 203.0.113.7.

### Alternative: create the VM in the OCI console (no Terraform, no registry)

1. Create a deploy key on your PC: `ssh-keygen -t ed25519 -f $HOME\.ssh\aiops_oci -N '""'`.
2. In https://cloud.oracle.com/compute/instances, click **Create instance**: image **Canonical Ubuntu 24.04**,
   shape **VM.Standard.A1.Flex** (2 OCPU / 12 GB), a public subnet with **Assign a public IPv4 address**, paste the
   contents of `aiops_oci.pub` as the SSH key, and under *Advanced options → Management* paste
   [`deploy/cloud-init-console.yaml`](deploy/cloud-init-console.yaml) as the cloud-init script.
3. In the VCN's security list restrict TCP **22** to your trusted public IPv4 address or network. Add TCP **80** and **443** from `0.0.0.0/0`. Keep automated deployment off until the server and its SSH host key are verified.
4. Wait for the VM to build the images. The initial HTTP address is only a setup page and health check. Enable HTTPS with the command above before entering a token.
   Admin token: `ssh -i $HOME\.ssh\aiops_oci ubuntu@<public-ip> "sudo grep ADMIN_TOKEN /opt/aiops/.env"`.
   Progress: `sudo tail -f /var/log/aiops-bootstrap.log`.
5. Optional CrewAI + Claude: add `ANTHROPIC_API_KEY=` in `/opt/aiops/.env` (with `sudo`), then `sudo /opt/aiops/deploy.sh`.
6. Manual deployment: add secrets `OCI_VM_HOST`, `OCI_VM_SSH_KEY` and `OCI_VM_HOST_KEY` and variables `OCI_DEPLOY_ENABLED=true`,
   `OCI_DEPLOY_MODE=build`. After successful CI and owner approval, manually run the workflow with `DEPLOY` on `main`.

## Run without Docker (Windows / PowerShell)

```powershell
pip install -r requirements.lock
```

```powershell
Copy-Item .env.example .env
```

Edit `.env`: set `ADMIN_TOKEN`, and `ANTHROPIC_API_KEY` if you want the LLM-driven CrewAI agents
(without it the system runs the rule-based agents, so everything still works offline).

Start the backend (creates `data/aiops_iot.db` and seeds devices on first start):

```powershell
python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

Open the public demo at http://localhost:8000 and the private operator dashboard at http://localhost:8000/admin (use the configured admin token for local development). Interactive API docs: http://localhost:8000/docs.

In a second terminal, run the simulator locally (about 3.5 minutes with all scenarios):

```powershell
python simulator/sensor_simulator.py --url http://localhost:8000 --admin-token change-me-admin-token --interval 2 --ticks 100
```

Then enter the admin token in the dashboard header and click **Run AI agents** (agents also run every
`AGENT_INTERVAL_SECONDS` automatically; CrewAI cycles call a paid LLM, so they never run more often than
`CREW_INTERVAL_SECONDS`, 15 minutes by default).

To start again from an empty database: `python -m backend.seed --reset`.

### Running the simulator in Google Colab

1. Start the backend as above, then expose it publicly, e.g. `cloudflared tunnel --url http://localhost:8000`
   (or `ngrok http 8000`).
2. Upload `simulator/colab_sensor_simulator.ipynb` to Colab (File → Upload notebook).
3. Set `BASE_URL` to the tunnel URL and `ADMIN_TOKEN` to your token, then run all cells.
   Section 3 also explores the simulated data offline and exports `sample_sensor_data.csv`.

After changing `sensor_simulator.py`, regenerate the notebook with `python simulator/build_notebook.py`.

## SQL database

Default is SQLite (`data/aiops_iot.db`); set `DATABASE_URL` for PostgreSQL or MySQL (install the driver listed in
`requirements.txt`). Tables:

| Table | Contents |
|---|---|
| `devices` | Device registry: type, zone, location, model, safe operating envelope, status, health score, current firmware |
| `sensor_readings` | Environmental + electrical readings (temperature, humidity, battery %/V, supply V, current, vibration, RSSI, board temp), tamper flag, error code, **anomaly flag / score / reasons**, trust flag (quarantine readings are retained but excluded from operational analytics) |
| `firmware_versions` | Approved firmware catalog per device type: latest, approved, vulnerable, CVE ids, checksum |
| `authentication_status` | One row per device: key hash, signing secret, auth state (authenticated/failed/locked/revoked/expired), failures, lockout, key expiry |
| `auth_events` | Audit trail of every authentication attempt |
| `alerts` | Severity, category, message, recommended action, source (rule engine / auth gateway / agent), status, de-duplicated occurrences |
| `maintenance_recommendations` | Prioritised maintenance actions from the rule engine and agents |
| `approval_requests` | Actions an agent asked for and the person's decision: evidence, status (pending/approved/rejected/expired), time, note |
| `agent_runs` | Every agent cycle: mode, risk level, summary and full JSON report |
| `seen_nonces` | Recently used request nonces (replay protection) |

## Security design

* **Provisioning**: `POST /api/v1/devices/register` (admin token) issues a per-device API key (stored only as SHA-256)
  and an HMAC signing secret, with a 90-day expiry.
* **Every telemetry request** carries `X-Device-Id`, `X-API-Key`, `X-Timestamp`, `X-Nonce` and
  `X-Signature = HMAC-SHA256(secret, "{timestamp}.{nonce}.{body}")`. The gateway rejects unknown devices (rogue),
  revoked/locked devices, bad keys, expired keys, clock skew > 5 min, reused nonces (replay) and signature mismatches
  (tampered payloads), and rejects data submitted for a different device id (impersonation).
* **Brute force**: ≥5 failures in 5 minutes raises a critical alert; 5 failures from one address
  block that address for that device for up to 10 minutes. The genuine device, at its own address, keeps working.
* **Content checks**: physically impossible values (spoofing), flat-lined data, physical tamper switch, unapproved firmware
  and firmware downgrades. The rule engine **quarantines** (flags as untrusted) tampered devices and unapproved firmware at once.
* **Revoke / reinstate**: a revoked device stays blocked, also when something registers it again. Only a registration
  with `"reinstate": true` gives it new credentials. Both decisions are written to `auth_events`.
* **Client addresses**: `X-Forwarded-For` is trusted only behind the production proxy (`FORWARDED_ALLOW_IPS`), so a
  client cannot fake its address to avoid the rate limits.
* **Release**: after a review, an operator releases a quarantined device (dashboard button or
  `POST /api/v1/devices/{id}/release`). Older evidence stops counting; new evidence quarantines it again.
* **Dashboard access**: the public demo exposes only recent trusted readings from the fixed simulator fleet. Private data and controls in production require an admin token or an authenticated HTTPS browser session. The public health check remains open, and sensitive HTTP API requests are blocked by the production proxy. The operator workspace always requires administrator authentication.
* **Retention**: `DATA_RETENTION_DAYS` deletes old readings, auth events and agent runs (default 0 = keep everything).
* **Backups off the server**: `powershell -ExecutionPolicy Bypass -File deploy\copy-backup.ps1 -Server ubuntu@<address>` copies and checks
  the newest nightly backup. It contains device credentials, so keep the copies private.
* **Alert hygiene**: an open alert counts its repeats instead of being created again; "Device offline" closes when the
  device returns; after 10 unregistered device ids the rest share one alert. Non-security warnings that have not recurred for `ALERT_AUTO_RESOLVE_HOURS` (24) close themselves;
  critical, security and firmware alerts always wait for a person.
* Agents can raise alerts, record recommendations and **ask** for a quarantine, but **cannot revoke credentials**;
  revocation (`POST /api/v1/devices/{id}/revoke`) stays a human decision.
* Production notes: device signing secrets are encrypted in the database with a persistent server-side encryption key. Keep that key separate from backups, use HTTPS, and keep the admin token private.

## AIOps and agents

**Real-time rule engine** (every reading): operating-envelope thresholds per device, robust z-score (median/MAD) against
the device's own last 60 readings, rate-of-change, flat-line, battery level, supply-rail tolerance (3.3 V / 24 V / 230 V ±10 %),
board over-temperature, ISO 10816-style vibration limits, RSSI, error codes, tamper, firmware compliance.
Alerts are de-duplicated (occurrence counters) to reduce noise. A health score (0-100) is maintained per device.

**CrewAI crew** (`backend/agents/crew.py`, sequential process, Claude via `CREW_LLM_MODEL`):

| Agent | Tools | Job |
|---|---|---|
| Device Health Agent | fleet overview, device report | Monitors device health, identifies failing/offline/degraded equipment and the failure mode |
| Anomaly Detection Agent | anomaly scan, device report, fleet overview, create alert | Analyses readings, separates real events (correlated across a zone, e.g. HVAC failure) from single-sensor faults or spoofing, raises anomaly alerts |
| Cybersecurity Agent | security report (incl. authentication status), firmware compliance, device report, create alert, request quarantine | Rogue devices, credential attacks, replay/integrity failures, physical tamper, locked/revoked devices, vulnerable/unapproved firmware |
| Maintenance Agent | maintenance forecast, device report, create recommendation | Battery depletion forecast (linear trend), vibration trend, corrective maintenance for failing devices |
| Incident Commander (coordinator) | (context from the four tasks) | Final JSON report: risk level, summary, findings per agent, prioritised actions with owners |

Without `ANTHROPIC_API_KEY` (or with `AGENT_MODE=rules`) the same four roles run as deterministic Python agents, so the
project runs end to end offline. If a CrewAI run fails in `auto` mode, the fallback report is produced and the error is kept
in `agent_runs.error`.

## Guardrails

**Agent guardrails** (`backend/agents/guardrails.py`; they apply to the CrewAI and the rule-based agents alike):

| Guardrail | What it does |
|---|---|
| Prompt-injection filter | Tool output that reaches the LLM (it contains device-controlled strings such as device ids and firmware versions) is stripped of control characters and instruction-like text, length-capped and fenced as `<tool_data>`. Every agent's backstory includes safety rules: treat tool data as untrusted, never invent device ids, never claim unconfirmed actions. |
| Action budget | Per run (shared by all agents, whichever thread they run in) at most `AGENT_MAX_ALERTS` alerts, `AGENT_MAX_RECOMMENDATIONS` recommendations and `AGENT_MAX_QUARANTINES` quarantines; the excess is rejected. |
| Human in the loop | An agent's quarantine is only a request. It waits under **Waiting for your decision** on the dashboard until someone with the admin token approves or rejects it (`POST /api/approvals/{id}/approve` or `/reject`). Unanswered requests expire after `APPROVAL_EXPIRE_HOURS` (24) without effect. Agent-triggered quarantine cannot bypass approval, including in development. The legacy false setting is unsupported and production refuses it. Pending proposals retain their original evidence and expiry. Automatic rejection/isolation of tampered telemetry by the deterministic security layer is separate. |
| Evidence-gated quarantine | An agent can ask for a quarantine only if the database holds evidence: signature, replay or impersonation failures, or a critical tamper/firmware/spoofing alert raised by the gateway or rule engine in the last 2 h (not by an agent). Evidence a person already reviewed (release or rejected request) does not count again. The evidence is shown with the request. |
| Input validation | Severity, category and priority enums, known device ids only, text length caps. |
| No destructive tools | Agents cannot revoke credentials or delete anything; that stays a human decision. |
| Output schema | The final report must match a strict schema (risk enum, ≤15 actions, priority enums). CrewAI retries the task up to 2× with the validation errors (task guardrail); if it still fails, the rule-based crew produces the report. |
| Report grounding | Recommended actions for devices that do not exist are removed from the report. The list of requests still waiting for approval comes from the database, not from the model. |
| Secret masking | Device keys, signing secrets and Anthropic/GitHub/AWS keys are masked in everything agents read or store. |
| Run limits | `max_iter` 8, `AGENT_MAX_SECONDS` per agent, `AGENT_MAX_RPM`, LLM timeout, one run at a time. |
| Audit | Every allowed/blocked decision is stored in the run's `report.guardrail_events`. |

**API guardrails** (`backend/api_guardrails.py`): per-IP sliding-window rate limits (telemetry / admin / read),
a 16 KB request-size limit, admin brute-force lockout (10 bad tokens in 15 min), security headers (CSP, frame-deny,
nosniff, no-store), finite and bounded telemetry values, a CORS allow-list, and `APP_ENV=production`, which refuses to
start with a default or short `ADMIN_TOKEN` and hides `/docs`. The dashboard HTML-escapes every value it renders.
Tests: `tests/test_guardrails.py`, `tests/test_operations.py`, `tests/test_repairs.py`, `tests/test_human_in_the_loop.py`, and `tests/test_crewai.py`, which
runs the real five-agent crew against a local stand-in for the Claude API (no key or cost).

## Troubleshooting and setup links

| Problem / task | Fix | Link |
|---|---|---|
| Docker Desktop "unable to start" / no WSL distribution | Run `wsl --install` as administrator, reboot, start Docker Desktop | https://learn.microsoft.com/windows/wsl/install |
| Installing Docker Desktop (Windows) | WSL 2 backend | https://docs.docker.com/desktop/setup/install/windows-install/ |
| Docker Desktop still fails | Troubleshooting guide | https://docs.docker.com/desktop/troubleshoot-and-support/troubleshoot/ |
| Git not installed | Git for Windows (or `winget install Git.MinGit` without admin) | https://git-scm.com/downloads/win |
| GitHub CLI login | `gh auth login`, then approve the device code | https://cli.github.com/ · https://github.com/login/device |
| PowerShell "running scripts is disabled" | Execution policies explained | https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_execution_policies |
| GitHub Actions secrets / variables | Settings → Secrets and variables → Actions | https://docs.github.com/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions |
| Terraform | Install ≥ 1.5 | https://developer.hashicorp.com/terraform/install |
| OCI CLI and API key (`~/.oci/config`) | Install and run `oci setup config` | https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/cliinstall.htm · https://docs.oracle.com/en-us/iaas/Content/API/Concepts/apisigningkey.htm |
| OCIR auth token / login | Profile → Auth tokens | https://docs.oracle.com/en-us/iaas/Content/Registry/Tasks/registrygettingauthtoken.htm |
| A1 shape "out of capacity" | Retry another availability domain or use `VM.Standard.E4.Flex` | https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm |
| CrewAI + Claude agents | Create an API key and set `ANTHROPIC_API_KEY` | https://platform.claude.com/ |
| CrewAI task guardrails | Reference | https://docs.crewai.com/en/concepts/tasks |
| Exposing a local backend to Colab | Quick tunnel: `cloudflared tunnel --url http://localhost:8000` | https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/do-more-with-tunnels/trycloudflare/ |
| Running the notebook | Upload `simulator/colab_sensor_simulator.ipynb` | https://colab.research.google.com/ |

## Simulated scenarios

| Tick | Scenario | Device(s) | Detected as |
|---|---|---|---|
| 15 | Failing battery cell | ENV-A02 | Battery low → critical, replace-battery recommendation |
| 20 | Bearing wear | MTR-D02 | Vibration trend, statistical outlier, excessive vibration |
| 30 | HVAC failure | CLD-C01, CLD-C02 | Temperature out of range; agents correlate it as a zone-wide event |
| 35 | Stuck sensor | ENV-B01 | Flat-lined sensor data |
| 40 | Brute-force login | CLD-C03 | Invalid API key → brute-force attack alert |
| 45 | Power surge / brown-out | PWR-E01 | Supply over/under-voltage, self-test error |
| 50 | Replay attack | ENV-A01 | Replayed nonce rejected |
| 55 | Payload tampering (MITM) | CLD-C01 | HMAC signature mismatch |
| 60 | Rogue device | ENV-X99 | Unregistered device |
| 65 | Physical tamper | ENV-A01 | Tamper switch → quarantine |
| 70 | Firmware downgrade | MTR-D03 | Downgrade detected |
| 75 | Malicious firmware | ENV-B02 | Unapproved firmware → quarantine |
| 80 | Data spoofing | PWR-E02 | Physically impossible values |

Devices ENV-B02, CLD-C03 and PWR-E02 also start on firmware with known (fictional) CVEs.

## Main API endpoints

| Method | Path | Auth |
|---|---|---|
| POST | `/api/v1/devices/register` | admin |
| POST | `/api/v1/devices/{id}/revoke`, `/api/v1/devices/{id}/release` | admin |
| POST | `/api/v1/telemetry` | device (API key + HMAC) |
| GET | `/api/summary`, `/api/devices`, `/api/devices/{id}`, `/api/readings`, `/api/timeseries` | - |
| GET | `/api/alerts`, `/api/recommendations`, `/api/firmware`, `/api/auth`, `/api/agents/runs` | - |
| POST | `/api/alerts/{id}/ack\|resolve\|reopen`, `/api/recommendations/{id}/schedule\|done\|reopen`, `/api/agents/run` | admin |

`-` means open only in development unless `REQUIRE_AUTH_FOR_READS=true`; production requires admin authentication. `/api/health` is always open.


## Advanced investigation and guardrails

The existing five CrewAI agents now receive a compact, independently generated evidence summary on each run.
The new investigation panel shows the six-step plan, numerical facts from the database, up to ten source row IDs
for each evidence category, and changes since the previous completed investigation. Model advice is separate from
these observations. An independent risk review highlights a model report that understates known evidence.
No recent trusted telemetry is explicitly shown as missing coverage, not a healthy warehouse.

External model usage is limited by `AGENT_DAILY_CREW_RUN_LIMIT` (default 12 attempted crew runs per rolling 24 hours;
0 disables model calls). Failed runs consume an attempt and the count survives restarts. This is a run ceiling,
not a monetary spending guarantee. Configure a provider spending limit separately. Rule-based monitoring continues
when the budget is exhausted. The existing per-agent time and iteration limits, action budgets, and human quarantine
approval still apply. See [advanced investigation guide](docs/ADVANCED_WAREHOUSE.md).


## Operator workspace (v1.5)

The private dashboard adds a read-only Claude question assistant, input/processing/output tracker, persistent operator communications, report feedback, and safe settings. See [requirements and implementation](docs/OPERATOR_WORKSPACE.md) for the full mapping, limits and deployment checks. For automatic private sign-in on the existing OCI host, use [Open-AIOps-Private.ps1](deploy/Open-AIOps-Private.ps1).

## Intelligence upgrade (v1.6)

See [bounded AGI-inspired capabilities](docs/INTELLIGENCE_V16.md) for RAG, memory, multimodal evidence, MCP, adaptive planning, evaluation and supervised feedback.

## Passive IoT detection (v1.7)

See [IoT detection mechanism and gateway setup](docs/IOT_DETECTION_V17.md). Existing signed telemetry is supplemented with optional authorised LAN multicast observation; discovery never automatically trusts a device.
