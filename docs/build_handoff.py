"""Generate docs/AIOps-Secure-IoT-Handoff.pdf.   Run: python docs/build_handoff.py
Contains no secrets: only where they are stored and how to read them."""
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (PageBreak, Paragraph, Preformatted, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

OUT = Path(__file__).with_name("AIOps-Secure-IoT-Handoff.pdf")
REPO = "https://github.com/haythamelamin70-png/aiops-secure-iot"
IP = "144.21.56.22"
DATE = "18 December 2026"

INK, MUTED, RULE, ACCENT, SOFT = (colors.HexColor(c) for c in ("#1f2328", "#5b636e", "#d0d7de", "#0b5cad", "#f3f6f9"))

ss = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=15, textColor=INK,
                    spaceBefore=10, spaceAfter=6)
H2 = ParagraphStyle("H2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, textColor=INK,
                    spaceBefore=8, spaceAfter=4)
BODY = ParagraphStyle("Body", parent=ss["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13.5,
                      textColor=INK, alignment=TA_LEFT, spaceAfter=4)
SMALL = ParagraphStyle("Small", parent=BODY, fontSize=8.5, leading=11.5, textColor=MUTED)
CELL = ParagraphStyle("Cell", parent=BODY, fontSize=8.5, leading=11.5, spaceAfter=0)
CELLB = ParagraphStyle("CellB", parent=CELL, fontName="Helvetica-Bold")
BUL = ParagraphStyle("Bul", parent=BODY, leftIndent=12, bulletIndent=2, spaceAfter=2)
CODE = ParagraphStyle("Code", fontName="Courier", fontSize=8, leading=10.5, textColor=INK,
                      backColor=SOFT, borderPadding=(5, 6, 5, 6), leftIndent=6, rightIndent=6,
                      spaceBefore=3, spaceAfter=7)
TITLE = ParagraphStyle("Title", parent=H1, fontSize=22, leading=27, spaceAfter=4)
SUB = ParagraphStyle("Sub", parent=BODY, fontSize=11, textColor=MUTED, spaceAfter=14)

story = []


def h1(t): story.append(Paragraph(t, H1))
def h2(t): story.append(Paragraph(t, H2))
def p(t, s=BODY): story.append(Paragraph(t, s))
def code(t): story.append(Preformatted(t.strip("\n"), CODE))
def bullets(items): story.extend(Paragraph(i, BUL, bulletText="\u2022") for i in items)


def table(rows, widths, header=True):
    data = [[Paragraph(str(c), CELLB if (header and r == 0) or (not header and i == 0) else CELL)
             for i, c in enumerate(row)] for r, row in enumerate(rows)]
    t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.4, RULE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
             ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5)]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), SOFT))
    else:
        style.append(("BACKGROUND", (0, 0), (0, -1), SOFT))
    t.setStyle(TableStyle(style))
    story.append(t)
    story.append(Spacer(1, 6))


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 10 * mm, "AIOps Secure IoT Monitoring System - handoff - " + DATE)
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.setStrokeColor(RULE)
    canvas.line(18 * mm, 13.5 * mm, A4[0] - 18 * mm, 13.5 * mm)
    canvas.restoreState()


# ------------------------------------------------------------------ 1. Summary
story.append(Paragraph("AIOps Secure IoT &amp; Electronics Monitoring System", TITLE))
story.append(Paragraph(f"Handoff document &middot; {DATE}", SUB))

h1("1. Summary")
p("An end-to-end agentic AIOps application for warehouse IoT monitoring. Simulated sensors (temperature, "
  "humidity, equipment health, battery level) send HMAC-signed telemetry to a FastAPI backend backed by a SQL "
  "database. Four specialist agents (Device Health, Anomaly Detection, Cybersecurity, Maintenance) and an "
  "Incident Commander analyse the fleet with CrewAI on Claude, or with equivalent rule-based agents when no API "
  "key is set. An HTML dashboard shows system health, readings, device status, security alerts, anomalies and "
  "maintenance recommendations. The stack runs in Docker, is tested by GitHub Actions and is deployed on Oracle "
  "Cloud Infrastructure (OCI).")

table([
    ["Item", "Value"],
    ["Source code", f'<link href="{REPO}" color="#0b5cad">{REPO}</link> (public)'],
    ["Live dashboard", f"http://{IP}  (OCI, London) - see status below"],
    ["API health", f"http://{IP}/api/health"],
    ["CI", f'<link href="{REPO}/actions" color="#0b5cad">{REPO}/actions</link> - green on main'],
    ["Local project", r"C:\Users\Haytham Elamin\Desktop\AI Project"],
], [38, 136])

h2("Status at handoff")
table([
    ["Area", "Status", "Notes"],
    ["Backend, database, simulator, dashboard", "Done, verified",
     "End-to-end run: 999 signed messages, all 13 injected scenarios detected."],
    ["Agents (rule-based)", "Done, verified", "Runs in CI smoke test and locally; report validated against schema."],
    ["Agents (CrewAI + Claude)", "Built, not run live", "Needs ANTHROPIC_API_KEY. Crew builds with all guardrails."],
    ["Guardrails", "Done, verified", "Automated tests: API, agent guardrails, operator workflow, audit repairs, CrewAI crew."],
    ["Docker", "Done, verified", "Images build and the full stack passes the CI smoke test on PostgreSQL."],
    ["GitHub CI", "Done, green", "Lint (ruff, shellcheck), tests on SQLite and PostgreSQL, Docker smoke test."],
    ["OCI instance", "Created, running", f"aiops-iot-vm, Always Free E2.1.Micro, public IP {IP}."],
    ["App on OCI", "Running", "Healthy on 18 December with demo traffic (about 1.6 million readings). "
                                "Redeploy to pick up later commits: sudo /opt/aiops/deploy.sh."],
    ["Continuous deployment", "Ready, not enabled", "Needs two GitHub secrets and two variables (section 6)."],
], [44, 30, 100])

# ------------------------------------------------------------------ 2. Architecture
h1("2. Architecture")
code("""
 Colab/Docker simulator --signed telemetry--> FastAPI backend --> PostgreSQL (SQLite locally)
                                                        |
                                    Agent runner (every 5 min or on demand)
                                    CrewAI + Claude  |  rule-based fallback
                       Device Health / Anomaly Detection / Cybersecurity / Maintenance
                                         -> Incident Commander report
                                                        |
                   HTML dashboard  <---  Caddy reverse proxy (ports 80/443 on OCI)
""")
table([
    ["Component", "Location", "Purpose"],
    ["Backend API", "backend/main.py", "Telemetry ingest, device/alert/recommendation APIs, serves dashboard."],
    ["Device security", "backend/security.py", "API key + HMAC-SHA256 signature, timestamp window, nonce replay "
                                                "protection, lockout, firmware allow-list."],
    ["API guardrails", "backend/api_guardrails.py", "Rate limits, admin brute-force lockout, body-size limit, "
                                                    "security headers/CSP, production config checks."],
    ["Agents", "backend/agents/", "crew.py (CrewAI), rule_agents.py (fallback), tools.py, guardrails.py, runner.py."],
    ["Database", "database/schema.sql", "devices, sensor_readings, firmware_versions, authentication_status, "
                                        "alerts, maintenance_recommendations, approval_requests, agent_runs, auth_events, seen_nonces."],
    ["Simulator", "simulator/", "sensor_simulator.py, Colab notebook colab_sensor_simulator.ipynb."],
    ["Dashboard", "dashboard/index.html", "Health, readings, device status, security alerts, anomalies, maintenance."],
    ["Containers", "Dockerfile, docker-compose.yml", "Non-root multi-stage images; local stack with PostgreSQL."],
    ["Production", "deploy/", "docker-compose.prod.yml, Caddyfile, deploy.sh, cloud-init and OCI scripts."],
    ["Terraform", "infra/terraform/", "Alternative full OCI provisioning (VCN, OCIR, VM) - not used for this VM."],
], [30, 46, 98])

# ------------------------------------------------------------------ 3. OCI
story.append(PageBreak())
h1("3. OCI deployment")
table([
    ["Region", "UK South (London), uk-london-1 - tenancy home region"],
    ["Compartment", "haythamelamin (root)"],
    ["Instance", "aiops-iot-vm - VM.Standard.E2.1.Micro (Always Free), 1 OCPU, 1 GB RAM + 4 GB swap, AD-2"],
    ["Image", "Canonical Ubuntu 24.04, 50 GB boot volume"],
    ["Public IP", IP],
    ["Network", "aiops-iot-vcn (10.20.0.0/16), aiops-iot-igw, aiops-iot-public-subnet (10.20.1.0/24)"],
    ["Ingress rules", "TCP 22 (SSH), 80 (HTTP), 443 (HTTPS) from 0.0.0.0/0; host iptables opened for 80/443"],
    ["App directory", "/opt/aiops (app checkout in /opt/aiops/app, data in /opt/aiops/pgdata)"],
    ["Bootstrap log", "/var/log/aiops-bootstrap.log"],
], [32, 142], header=False)

h2("How it was created")
p("From OCI Cloud Shell, with <font face='Courier'>deploy/oci-cloudshell-create.sh</font>. The script is "
  "idempotent: re-running it reuses the network and an existing running VM. On first boot "
  "<font face='Courier'>deploy/cloud-init-console.yaml</font> installs Docker, adds swap, opens the firewall, "
  "clones the repository and runs <font face='Courier'>deploy/bootstrap-vm.sh</font>, which generates the "
  "database password and admin token on the VM and starts the stack in build mode.")
p("The free Arm shape (VM.Standard.A1.Flex) returned <i>Out of host capacity</i> in London, so the Always Free "
  "x86 Micro shape was used. To move to Arm later (2 OCPU / 12 GB, also free), run in Cloud Shell:", SMALL)
code("""curl -fsSL https://raw.githubusercontent.com/haythamelamin70-png/\\
aiops-secure-iot/main/deploy/oci-cloudshell-create.sh \\
  | NAME=aiops-arm bash -s -- '<contents of aiops_oci.pub>'
# default shape is VM.Standard.A1.Flex (2 OCPU / 12 GB)""")

# ------------------------------------------------------------------ 4. Access & secrets
h1("4. Access and secrets")
p("No secret is stored in this document or in the repository. The table says where each one lives.")
table([
    ["Secret", "Where it is", "How to read or change it"],
    ["SSH private key", r"C:\Users\Haytham Elamin\.ssh\aiops_oci (no passphrase)",
     "Keep private. Public key: aiops_oci.pub. Back it up; without it, use OCI console connection to recover."],
    ["Admin token (dashboard 'Run AI agents', admin APIs)", "/opt/aiops/.env on the VM (root-only)",
     "ssh ... \"sudo grep ADMIN_TOKEN /opt/aiops/.env\""],
    ["PostgreSQL password", "/opt/aiops/.env on the VM", "Generated at first boot; only containers use it."],
    ["Anthropic API key", "Not set yet", "Create at platform.claude.com/settings/keys, add to /opt/aiops/.env "
                                         "(and local .env), then redeploy."],
    ["GitHub access", "gh CLI login on this PC (repo, workflow scopes)", "gh auth status"],
    ["OCI console", "Your Oracle Cloud account (Free Trial)", "cloud.oracle.com"],
], [36, 54, 84])
code(f"""ssh -i $HOME\\.ssh\\aiops_oci ubuntu@{IP}
ssh -i $HOME\\.ssh\\aiops_oci ubuntu@{IP} "sudo grep ADMIN_TOKEN /opt/aiops/.env\"""")

# ------------------------------------------------------------------ 5. Runbook
h1("5. Operations runbook")
table([
    ["Task", "Command (on the VM unless noted)"],
    ["Check health", f"curl http://{IP}/api/health   (from anywhere)"],
    ["Watch first-boot build", "sudo tail -f /var/log/aiops-bootstrap.log"],
    ["Container status", "sudo docker ps"],
    ["Backend logs", "sudo docker logs --tail 100 -f $(sudo docker ps -qf name=backend)"],
    ["Redeploy latest main", "sudo /opt/aiops/deploy.sh"],
    ["Deploy a specific commit", "sudo /opt/aiops/deploy.sh &lt;git-sha&gt;"],
    ["Enable CrewAI + Claude", "sudo nano /opt/aiops/.env  (set ANTHROPIC_API_KEY=...), then sudo /opt/aiops/deploy.sh"],
    ["Stop the demo simulator", "Set COMPOSE_PROFILES= (empty) in /opt/aiops/.env, then redeploy"],
    ["HTTPS with a domain", "Point a DNS A record at the IP, set SITE_ADDRESS=your.domain in .env, redeploy "
                            "(Caddy obtains the certificate)"],
    ["Run locally (PC)", "docker compose up -d --build, then open http://localhost:8000"],
    ["Run tests (PC)", "pip install -r requirements-dev.txt; pytest -q"],
], [42, 132])

# ------------------------------------------------------------------ 6. CI/CD
h1("6. GitHub CI/CD")
p("<b>CI</b> (<font face='Courier'>.github/workflows/ci.yml</font>) runs on every push and pull request: ruff, "
  "shellcheck, all tests on SQLite and on PostgreSQL 16, then builds both images and smoke-tests the full stack "
  "with the simulator and a rule-based agent run.")
p("<b>CD</b> (<font face='Courier'>.github/workflows/deploy-oci.yml</font>) is installed but skipped until enabled. "
  "For this VM use build mode, which needs no container registry. In the repository's Settings &gt; Secrets and "
  "variables &gt; Actions add:")
table([
    ["Type", "Name", "Value"],
    ["Secret", "OCI_VM_HOST", IP],
    ["Secret", "OCI_VM_SSH_KEY", r"Full contents of C:\Users\Haytham Elamin\.ssh\aiops_oci (private key)"],
    ["Variable", "OCI_DEPLOY_ENABLED", "true"],
    ["Variable", "OCI_DEPLOY_MODE", "build"],
], [24, 46, 104])
p("Each push to main then SSHes to the VM, checks out that commit, rebuilds and verifies /api/health. Registry "
  "mode (OCIR, multi-arch images) is documented in the README for the Terraform path.", SMALL)

# ------------------------------------------------------------------ 7. Guardrails
h1("7. Guardrails")
bullets([
    "<b>Device telemetry:</b> per-device API key + HMAC-SHA256 signature, 5-minute timestamp window, nonce replay "
    "protection, failed-auth lockout, identity and firmware checks; physically impossible readings rejected.",
    "<b>API:</b> sliding-window rate limits (telemetry / admin / read), admin brute-force lockout, 16 KB body limit, "
    "CSP and security headers, CORS allow-list, docs hidden and weak admin tokens refused when APP_ENV=production.",
    "<b>Agents:</b> tool output sanitised against prompt injection and wrapped as untrusted data; per-run budgets "
    "(15 alerts, 20 recommendations, 3 quarantines); an agent can only ask for a quarantine, with recorded evidence (bad signatures, "
    "replays, impersonation, tampered firmware), and a person approves or rejects it on the dashboard; unanswered requests expire; agents can never revoke credentials; final report validated against a schema "
    "with retries; time, request-rate and LLM-timeout limits; every allowed or blocked action written to "
    "guardrail_events.",
])

# ------------------------------------------------------------------ 8. Open items
h1("8. Open items and next steps")
table([
    ["#", "Item", "Owner", "Notes"],
    ["1", "Decide who may read the dashboard", "You", "Set REQUIRE_AUTH_FOR_READS=true in /opt/aiops/.env to require "
     "the admin token for reads; set DATA_RETENTION_DAYS to limit database growth."],
    ["2", "Add ANTHROPIC_API_KEY and test CrewAI live", "You", "Dashboard should show Mode: crewai."],
    ["3", "Enable continuous deployment", "You", "Secrets and variables in section 6."],
    ["4", "Move to the free Arm VM when capacity allows", "Optional", "Better performance; command in section 3."],
    ["5", "Restrict SSH (port 22) to your IP", "Recommended", "Edit the default security list ingress rule."],
    ["6", "Add a domain for HTTPS", "Optional", "SITE_ADDRESS in /opt/aiops/.env."],
    ["7", "Local Docker Desktop needs WSL", "Optional", "Run 'wsl --install' as administrator, then restart."],
], [7, 56, 26, 85])

h2("Useful links")
table([
    ["Purpose", "URL"],
    ["Repository", REPO],
    ["OCI instances (London)", "https://cloud.oracle.com/compute/instances?region=uk-london-1"],
    ["Claude API keys", "https://platform.claude.com/settings/keys"],
    ["OCI Always Free resources", "https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm"],
    ["OCI out-of-capacity help", "https://docs.oracle.com/en-us/iaas/Content/Compute/known-issues.htm"],
    ["CrewAI docs", "https://docs.crewai.com"],
], [44, 130])
p("Links other than the repository, OCI console and Claude keys page were not opened to check.", SMALL)

doc = SimpleDocTemplate(str(OUT), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                        bottomMargin=18 * mm, title="AIOps Secure IoT - Handoff", author="AIOps project")
doc.build(story, onFirstPage=footer, onLaterPages=footer)
print(OUT)
