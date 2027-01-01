# Version 1.6 — bounded AGI-inspired capabilities

This is not Artificial General Intelligence (AGI). It extends the existing five-agent
warehouse application with explicit, verifiable capabilities across input, processing,
and output. Existing guardrails, daily budgets, private sign-in and human approval remain.

## Inputs

- Sensor telemetry, known and rejected devices, dashboard, communications and feedback:
  the existing protected APIs remain in use.
- Text questions, optional image, first video frame, audio duration and sampled RMS
  amplitude, and optional operator-entered transcript. The browser extracts media
  locally; only a bounded JPEG or numeric statistics and supplied text are sent when
  the operator asks Claude. No automatic audio transcription, full video understanding
  or continuous surveillance. Do not upload confidential images or personal information.
- Reference profile: warehouse, manufacturing or data centre. Other profiles provide
  general reference context, not live measurements from those industries.
- Reviewed feedback: an administrator explicitly chooses one of four predefined review
  focuses. Arbitrary notes never enter the agent instructions.

## Processing

- Retrieval-Augmented Generation (RAG): deterministic local lexical matching against
  curated, versioned reference cards; each card has an identifier. No vector database,
  arbitrary website retrieval, or external embeddings.
- Long-term evidence memory: bounded, validated numeric snapshots from up to 30 completed
  runs in the last 30 days. Trends are overlapping observations, not proof of causation.
- Adaptive planning: evidence and approved focus determine advisory steps and priorities.
  The five existing specialists remain the execution team. They receive bounded reference
  context, trend summary and plan, not raw historical prompts.
- Human-supervised improvement: feedback is persisted and a reviewed predefined focus is
  recorded in a new learning_decisions table. No automated retraining, self-modification
  or guardrail changes. This is adaptation of guidance, not learning model weights.
- Model Context Protocol (MCP): a local stdio server provides three fixed read-only
  tools (fleet evidence, historical evidence, curated retrieval); it does not expose
  a network port. An authorised operator can configure an MCP client to launch
  `ssh -i <key> ubuntu@<host> sudo docker exec -i aiops-iot-backend-1 python -m backend.mcp_server`.
  Use an SSH key and existing server access; do not add credentials to the repository.
  CrewAI currently shares these retrieval concepts/functions directly, not via MCP transport.
- Independent evaluation: checks report availability, evidence risk floor, data coverage
  and reference availability. The resulting score is not a causal accuracy or safety certification.

## Outputs

Private dashboard: source-labelled retrieved knowledge, historical observations, adaptive
plan, review checks, human-approved focus, advisory Claude answers. Existing agent incident
reports retain the new context and evaluations, alongside legacy fields and approval requests.
No equipment commands or external communications have been added. Public dashboard unchanged.

## Testing and deployment

- GitHub CI covers SQLite/PostgreSQL and Docker smoke tests; added tests verify anonymous
  access denial, reference domain matching, adaptive plans, feedback validation, bounded
  media input, advisory evaluation and the read-only MCP tool functions.
- Verify actual MCP client handshake and image/video/audio browser workflow on the deployment
  before relying on them. Claude vision requires the configured model to support images.
- Existing three-assistant-attempts/day and crew-run budgets still apply; no extra automated
  model calls. Only explicit requests transmit optional media.
- Back up database/configuration before deployment. New table is created by SQLAlchemy at
  startup. The public demo and production auth requirements are unchanged.
