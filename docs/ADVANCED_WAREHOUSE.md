# Advanced warehouse investigation — operator guide

This is a bounded Artificial Intelligence (AI) multi-agent application, not Artificial General Intelligence (AGI).

## How the parts connect

```mermaid
flowchart TD
    A[Warehouse sensor simulator] --> B[FastAPI: verify signed readings]
    B --> C[(PostgreSQL: readings, alerts and device state)]
    C --> D[Fixed read-only investigation plan]
    D --> E[Five CrewAI agents / rule-based fallback]
    E --> F[Validate report; compare risk with observed evidence]
    F --> G[Store report, evidence IDs, memory and audit]
    G --> C
    G --> H[Dashboard: human review]
    E --> I[Bounded alert, recommendation or quarantine request]
    I --> H
    H --> J[Operator decides whether to quarantine]
```

GitHub holds the code. Docker packages the application and PostgreSQL together.
Oracle Cloud Infrastructure (OCI) is the future server location, not a tested live connection.

## What is new?

- **Plan:** six fixed stages, not a free-form instruction or shell command.
- **Collect:** database counts of registered devices, unhealthy devices, trusted readings and anomalies,
  untrusted readings, failed authentication, unresolved rule/auth alerts and pending approvals.
  Readings and authentication events use a one-hour server receipt/time window. Rule-engine and
  authentication-gateway alerts are counted, but agent-generated alerts are not independent evidence.
- **Memory:** compare numerical counters with the most recent valid completed investigation among the last ten
  completed runs. The previous model's words are never replayed as instructions. Counts from overlapping
  time windows are not independent event counts.
- **Reason:** the configured five agents get the numeric facts and memory; the deterministic rule agents
  continue working if the model is unavailable. No new arbitrary command, web or cloud tool is given to agents.
- **Review:** an independent risk indicator is derived from observed evidence; if the agent's report rates it
  lower, human review is requested. The highest of the two risks is displayed as review risk. Missing trusted
  telemetry is explicitly reported. The indicator is a conservative heuristic, not a proven diagnosis.
- **Audit:** the report contains evidence row IDs (latest ten per category), plan, memory, budget and original
  agent assessment. Row IDs may no longer be available after data retention removes records.
- **Action:** model tools can create bounded internal alerts, maintenance recommendations and evidence-backed
  quarantine requests. Production requires a human to approve quarantine. No device control, credential
  revocation, cloud modification or actual maintenance is performed by the language model.

## Model budget

`AGENT_DAILY_CREW_RUN_LIMIT=12` permits at most 12 attempted external-model crew runs in a rolling 24-hour
window in this supported **single backend instance** architecture. The reservation is stored before the model
call, including failures. Set it to 0 to run only rules. This is not a monetary budget or exact token cap:
one crew run contains several model calls; set a spending cap with the provider too. The current per-agent
iteration/time/rate settings still apply. Do not run multiple backend replicas without adding distributed
locking and a transactional quota mechanism. Very small data retention windows or manual deletion can
remove the run history and budget reservations.

## Test before deployment

On a separate development machine (do not run against the live database):

1. `pytest -q tests` checks authentication, rules, approvals, evidence, memory, budget and the simulated Claude
   service. The simulated provider does not establish real Claude quality or account access.
2. GitHub Actions runs the suite using SQLite and PostgreSQL, builds Docker containers, and rehearses production
   deployment on isolated runner machines. It does not deploy to Oracle.
3. For a new local test stack, use `docker compose up -d --build --wait db backend`, run the simulator, then
   click **Run AI agents** in the dashboard using your local development token. Expand **Independent evidence
   and investigation memory**. Run twice to compare changes. The commands build/start local containers, so
   obtain permission when working on someone else's live system.

## Before connecting to Oracle Cloud

- Verify a temporary OCI CLI login and list compute instances, region, networking and cost/quota restrictions.
- Obtain owner approval for creating a virtual machine, storage and network resources. Use the existing
  Terraform or manual console deployment instructions, restricted Secure Shell access and encrypted HTTPS.
- Store secrets outside GitHub source files, verify the server host key, configure a domain and test backups.
- Review draft code and successful CI before merging. The proposed deployment workflow is manual only: main
  branch, explicit DEPLOY confirmation and successful CI for that exact commit. Configure GitHub production
  environment required reviewers. Keep OCI_DEPLOY_ENABLED off until approval and setup.
- Live model quality, OCI permissions, network reachability, cloud costs and production penetration testing
  require separate verification. No live cloud deployment is implied by passing tests.
