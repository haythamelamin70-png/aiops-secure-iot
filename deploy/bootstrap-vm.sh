#!/usr/bin/env bash
# First-boot setup for a VM created in the OCI console with deploy/cloud-init-console.yaml.
# Generates secrets on the VM (never typed into a browser), then builds and starts the stack.
set -euo pipefail

mkdir -p /opt/aiops/pgdata /opt/aiops/caddy
ENV_FILE=/opt/aiops/.env

if [[ ! -f "$ENV_FILE" ]]; then
  umask 077
  cat > "$ENV_FILE" <<EOF
# Generated on first boot. Edit with sudo, then run: sudo /opt/aiops/deploy.sh
DEPLOY_MODE=build
IMAGE_REGISTRY=local
IMAGE_TAG=latest
POSTGRES_DB=aiops_iot
POSTGRES_USER=aiops
POSTGRES_PASSWORD=$(openssl rand -hex 24)
ADMIN_TOKEN=$(openssl rand -hex 24)
SIGNING_KEY_ENCRYPTION_KEY=$(openssl rand -hex 32)
ANTHROPIC_API_KEY=
AGENT_MODE=auto
AGENT_INTERVAL_SECONDS=300
SITE_ADDRESS=:80
COMPOSE_PROFILES=demo
EOF
  chmod 600 "$ENV_FILE"
fi

install -m 755 /opt/aiops/app/deploy/deploy.sh /opt/aiops/deploy.sh
/opt/aiops/deploy.sh
echo "Bootstrap finished. Keep the generated configuration private."
