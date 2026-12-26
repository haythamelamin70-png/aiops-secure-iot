#!/usr/bin/env bash
# (Re)deploy the stack on the OCI VM.   Usage: sudo /opt/aiops/deploy.sh [git-sha-or-image-tag]
#
# DEPLOY_MODE (in /opt/aiops/.env):
#   registry (default) - pull <IMAGE_REGISTRY>/aiops-*:<tag> from OCIR (Terraform + GitHub Actions path)
#   build              - check out <sha> of the GitHub repo in /opt/aiops/app and build the images
#                        on the VM (OCI console path, no registry needed)
set -euo pipefail
cd /opt/aiops

set_env() {  # set_env KEY VALUE  (update or append in .env)
  if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi
}

set -a
# shellcheck disable=SC1091
source .env
set +a
MODE="${DEPLOY_MODE:-registry}"
REF="${1:-}"
# A legacy installation needs a one-time persistent key before the new backend starts.
# Never print the key. Save a separate secure copy before an upgrade or restore.
if [[ -z "${SIGNING_KEY_ENCRYPTION_KEY:-}" ]]; then
  umask 077
  SIGNING_KEY_ENCRYPTION_KEY="$(openssl rand -hex 32)"
  set_env SIGNING_KEY_ENCRYPTION_KEY "$SIGNING_KEY_ENCRYPTION_KEY"
  export SIGNING_KEY_ENCRYPTION_KEY
fi
chmod 600 .env

if [[ "$MODE" == "build" ]]; then
  APP=/opt/aiops/app
  git -C "$APP" fetch --quiet origin
  if [[ -n "$REF" ]]; then git -C "$APP" checkout --quiet --detach "$REF"; else git -C "$APP" checkout --quiet --detach origin/main; fi
  TAG="$(git -C "$APP" rev-parse --short HEAD)"
  set_env IMAGE_TAG "$TAG"
  if ! cmp -s "$APP/deploy/deploy.sh" /opt/aiops/deploy.sh; then   # continue with the version being deployed
    install -m 755 "$APP/deploy/deploy.sh" /opt/aiops/deploy.sh
    exec /opt/aiops/deploy.sh "$(git -C "$APP" rev-parse HEAD)"
  fi
  if [[ -f "$APP/deploy/backup.sh" ]]; then
    install -m 755 "$APP/deploy/backup.sh" /opt/aiops/backup.sh
    /opt/aiops/backup.sh --install
  fi
  COMPOSE=(docker compose --env-file /opt/aiops/.env -f "$APP/deploy/docker-compose.prod.yml"
           -f "$APP/deploy/docker-compose.build.yml")
  CADDYFILE="$APP/deploy/Caddyfile"
  IMAGE_TAG="$TAG" "${COMPOSE[@]}" build
  IMAGE_TAG="$TAG" "${COMPOSE[@]}" up -d --remove-orphans
else
  TAG="${REF:-latest}"
  set_env IMAGE_TAG "$TAG"
  if [[ -n "${OCIR_USERNAME:-}" && -n "${OCIR_TOKEN:-}" ]]; then
    echo "${OCIR_TOKEN}" | docker login "${IMAGE_REGISTRY%%/*}" -u "${OCIR_USERNAME}" --password-stdin
  fi
  if [[ ! -f /opt/aiops/backup.sh ]]; then
    echo "Missing backup.sh; install the matching deployment files and try again." >&2
    exit 1
  fi
  /opt/aiops/backup.sh --install
  COMPOSE=(docker compose --env-file /opt/aiops/.env -f /opt/aiops/docker-compose.prod.yml)
  CADDYFILE=/opt/aiops/Caddyfile
  IMAGE_TAG="$TAG" "${COMPOSE[@]}" pull
  IMAGE_TAG="$TAG" "${COMPOSE[@]}" up -d --remove-orphans
fi
docker image prune -f >/dev/null

# The proxy keeps the old Caddyfile after an update (the file is replaced, not edited): recreate it then.
PROXY="$("${COMPOSE[@]}" ps -q proxy || true)"
if [[ -n "$PROXY" ]] && ! docker exec "$PROXY" cat /etc/caddy/Caddyfile 2>/dev/null | cmp -s - "$CADDYFILE"; then
  echo "The Caddyfile changed: recreating the proxy."
  IMAGE_TAG="$TAG" "${COMPOSE[@]}" up -d --no-deps --force-recreate proxy
fi

# Ask the backend itself (its container health check calls /api/health). Going through the proxy
# would not work reliably once SITE_ADDRESS is a domain name.
for _ in $(seq 1 60); do
  ID="$("${COMPOSE[@]}" ps -q backend || true)"
  if [[ -n "$ID" && "$(docker inspect -f '{{.State.Health.Status}}' "$ID" 2>/dev/null)" == "healthy" ]]; then
    echo "Deployed ${TAG} (${MODE} mode): healthy."
    exit 0
  fi
  sleep 3
done
echo "Deployment of ${TAG} did not become healthy" >&2
"${COMPOSE[@]}" ps
"${COMPOSE[@]}" logs --tail=80 backend
exit 1
