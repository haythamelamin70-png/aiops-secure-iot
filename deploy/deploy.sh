#!/usr/bin/env bash
# Pull the requested image tag from OCIR and (re)start the stack on the OCI instance.
# Usage (on the VM):  sudo /opt/aiops/deploy.sh <image-tag>
# Called by the GitHub Actions deploy job over SSH, and by cloud-init on first boot.
set -euo pipefail
cd /opt/aiops

TAG="${1:-latest}"
if grep -q '^IMAGE_TAG=' .env; then
  sed -i "s/^IMAGE_TAG=.*/IMAGE_TAG=${TAG}/" .env
else
  echo "IMAGE_TAG=${TAG}" >> .env
fi

# shellcheck disable=SC1091
set -a; source .env; set +a

if [[ -n "${OCIR_USERNAME:-}" && -n "${OCIR_TOKEN:-}" ]]; then
  echo "${OCIR_TOKEN}" | docker login "${IMAGE_REGISTRY%%/*}" -u "${OCIR_USERNAME}" --password-stdin
fi

docker compose -f docker-compose.prod.yml pull
docker compose -f docker-compose.prod.yml up -d --remove-orphans
docker image prune -f >/dev/null

for i in $(seq 1 40); do
  if curl -fsS http://127.0.0.1/api/health >/dev/null 2>&1; then
    echo "Deployed ${TAG}: healthy."
    exit 0
  fi
  sleep 3
done
echo "Deployment of ${TAG} did not become healthy" >&2
docker compose -f docker-compose.prod.yml ps
docker compose -f docker-compose.prod.yml logs --tail=80 backend
exit 1
