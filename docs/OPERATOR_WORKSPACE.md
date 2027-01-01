# AIOps project — requirements to implementation (v1.5)

Based on Haytham's supplied requirements diagram. This release extends the existing OCI
deployment, not replaces it. The public demo remains read-only and the private dashboard
requires administrator authentication (SSH-issued browser session or admin credential).

## End-to-end design

```mermaid
flowchart LR
  S[12 simulated sensors] --> B[FastAPI backend]
  U[Private operator dashboard] --> B
  N[Registered and unknown device communications] --> B
  B --> G[Authentication and rule guardrails]
  G --> D[(PostgreSQL)]
  D --> C[Five CrewAI agents]
  C --> L[Claude LLM]
  L --> C
  C --> R[Validated incident report]
  R --> U
  D --> A[Read-only Claude question assistant]
  U --> A
  A --> U
  U --> F[Operator notes and report feedback]
  F --> D
  R --> H[Human approval for quarantine]
```

## Requirements traceability

| Requirement from the attachment | Implementation |
| --- | --- |
| Sensors | Existing signed telemetry, simulator and live charts |
| UI as LLM | Private Ask Claude panel, explicit question, bounded trusted snapshot, advisory answer, no tools or commands |
| Internet devices detection | Registered device and reporting counts, rejected unknown identifiers and auth failures; no external network scanning |
| Communications | Persistent private shift-handover message log, existing alerts and approvals; no automatic external delivery |
| Dashboard | Existing full admin dashboard and separate public demo |
| Visual tracker | Live input counters, latest persisted run status, mode, agent roles, review/risk, output counts and recent run history |
| Feedback | Store helpful/needs-improvement rating and human note against completed report |
| Security | Existing HMAC, replay prevention, encryption, admin authentication, action guardrails and human approval; all new endpoints require admin |
| Settings | Browser-local refresh interval and read-only server safety/budget settings |
| Artificial general intelligence | Bounded agentic AI, not a claim of true AGI |
| Guardrails | Existing action and output validation plus isolated read-only assistant and limited inputs |
| Agentic assistance with LLM | Existing five CrewAI specialists/commander and separate question interface using configured Claude model |
| Outputs | Incident reports, alerts, advisory maintenance recommendations, approval requests and private answers |

## Operation

- Open the private dashboard at `/admin` using the existing private sign-in workflow.
- Use the visual tracker to see inputs, processing and outputs. A running crew's individual
  steps are not instrumented; the tracker does not invent progress.
- Ask Claude only when you choose. The additional question assistant is enabled for an
  Anthropic model when the key and model runs are enabled. It permits **three attempts per
  rolling 24 hours**, including failures, in the current single-backend deployment. It has
  no tools or device controls and never stores raw questions or answers. It sends the
  masked question plus recent numeric readings and aggregate counts to Claude. Do not
  include personal data or credentials in questions. This limit is separate from the crew
  run limit; setting the crew limit to zero disables the question assistant as well.
- Record shift notes and review a completed incident report. Feedback is stored for human
  review, not automatically fed into the model or used for training.
- Browser refresh preference is saved locally. Server secrets, guardrail controls and
  model limit remain server-side; there is no web control to turn off protection.
- The public dashboard contains none of the operator features.

## Deployment and checks

The new tables are created by the existing SQLAlchemy startup schema creation; existing
tables and data are retained. Back up the database and configuration before release.
Run SQLite and PostgreSQL CI, Docker smoke tests, and verify anonymous users cannot use
workspace API endpoints. Verify private access, note persistence, mock assistant budget,
and output tracker. A live Claude call should be made only by an authorised operator.
