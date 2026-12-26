# Secure first deployment — warehouse project

This is a checklist, not proof that a cloud server is running. Do not create resources, enable deployment or run an upgrade without the project owner's approval.

## 1. What the security update changes

- Production dashboard data always requires the admin token. The browser no longer remembers the token in persistent storage.
- The production Caddy proxy permits a public HTTP health check but rejects other HTTP API requests. Use a valid HTTPS address for readings and admin actions. The internal demo simulator uses the isolated Docker service address.
- Device signing secrets are encrypted using authenticated AES-256-GCM encryption (a standard data-encryption method) with a separate 32-byte key generated on the server. Existing device credentials are migrated during startup; they are not rotated. Local development without the key still uses plaintext test credentials.
- Quarantined readings are saved for investigation and excluded from normal history, chart calculations, health and maintenance statistics. Use the protected readings endpoint with `include_untrusted=true` to inspect those records. Historical records before the update have no reliable per-reading trust information; the migration marks currently quarantined devices' prior readings untrusted, but cannot identify all older quarantine periods.
- Sensor messages must contain a relevant measurement. An identity by itself does not count as normal sensor data.
- Agent-generated alerts cannot refresh the original rule-engine or security-gateway alert, and report text is checked for secrets.
- Custom fault schedules now reach the simulated devices.
- Both deployment modes install nightly backups. Manual deployment requires the verified server host key.

## 2. What Haytham needs before the first cloud server

1. An accessible Oracle Cloud Infrastructure (OCI) account and selected region.
2. Approval of the server shape, storage size and estimated price shown in the OCI console. Free-tier availability and charges depend on the actual account and resources; do not assume the server is free.
3. A public Secure Shell (SSH) key from your computer. Keep its private key on the computer; do not paste it into chat.
4. Your own trusted public IPv4 address or limited network range for SSH access, normally a single address with /32.
5. A domain name that points to the server, or a supported dynamic DNS name, for a trusted HTTPS certificate.
6. Optional: an Anthropic key for live Claude agents. Keep it in the server's private configuration, not GitHub code or chat.

## 3. Create and verify the server (only after approval)

For the simplest demonstration use the OCI console and the build-on-server route from the README. Choose Ubuntu 24.04 and a suitable server shape after confirming availability and cost. Paste the approved repository's cloud-init configuration. The initial HTTP page must not be used for credentials.

Restrict SSH port 22 to the trusted admin network. Allow public ports 80 and 443 for the reverse proxy. Do not expose PostgreSQL port 5432 or backend port 8000.

After the server exists, inspect its status and connect using the locally held SSH key. Confirm the SSH public host key from the trusted OCI console before accepting or configuring it. On the server, these checks do not change running services:

- `sudo systemctl status docker --no-pager` checks Docker.
- `sudo docker ps` lists containers and health.
- `sudo systemctl status aiops-backup.timer --no-pager` checks the backup schedule.
- `curl -fsS http://127.0.0.1/api/health` checks the local proxy when the HTTP setup address is configured.

Do not display the server's entire .env file: it contains passwords and keys. Do not enable automation until manual connection and HTTPS work.

## 4. Before an upgrade on an existing server

- Confirm a recent database backup and store an off-server copy. An older backup may contain unencrypted signing secrets; protect all backups using encrypted storage.
- Back up the signing encryption key and the private server configuration **separately** from the database. If the key is lost, encrypted device credentials cannot be recovered. A database backup alone is not sufficient for a credential-preserving restore.
- The new code encrypts stored secrets and adds a trust column during startup. Rollback to an older backend requires the pre-upgrade backup and matching configuration; the old backend cannot authenticate devices using the new encrypted values. Plan and approve downtime before applying.
- Terraform state and cloud-init metadata may contain other deployment secrets. Restrict access to them; never commit them to Git.
- Keep the cloud deployment workflow disabled until a trusted connection method is in place. GitHub-hosted runners are not automatically permitted by the restricted SSH rule. Prefer a controlled runner or manual deployment over opening port 22 to everyone.

## 5. Acceptance checklist (pending on a real server)

- HTTPS works with a trusted certificate. HTTP API requests for sensitive data are refused.
- Anonymous warehouse data requests are rejected; the correct administrator can access data.
- PostgreSQL and the backend are not exposed publicly.
- Sensor data reaches the database; a high temperature produces an alert.
- A tampered or replayed message is rejected; a quarantined device's data does not contaminate charts.
- All five Claude agents complete a real run, or the dashboard accurately reports the rule-based fallback.
- A database backup and the separate key can be restored on an isolated test system.
- The actual server is running the approved GitHub revision.

Do not treat demonstration firmware names, thresholds or vulnerability IDs as validated industrial safety limits or real device attestation. Real warehouse operation requires device integration, site-specific engineering review, access controls, monitoring and a separate security assessment.

The advanced version uses a manual-only GitHub workflow: successful CI for the exact main commit plus an explicit DEPLOY confirmation. Configure production environment reviewers before enabling it.
