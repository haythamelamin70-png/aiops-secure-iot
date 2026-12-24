#!/usr/bin/env bash
# Turn on HTTPS on the OCI VM. If no valid certificate arrives, the previous settings come back.
#   sudo /opt/aiops/app/deploy/enable-https.sh <name> [<old address>]
#   sudo /opt/aiops/app/deploy/enable-https.sh 203-0-113-7.sslip.io 203.0.113.7
#
# <name> must point at this server. Without a domain of your own, sslip.io gives every public IP
# address a free name: write the address with dashes, as above. <old address> is redirected to <name>.
set -euo pipefail
NAME="${1:?usage: enable-https.sh <name> [<old address>]}"
OLD="${2:-}"
TRIES="${HTTPS_TRIES:-40}"
[[ "$NAME$OLD" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "Give plain names, without http:// or a port." >&2; exit 1; }
cd /opt/aiops

set_env() {
  if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi
}

# Deploy the version that is already running: only the settings change.
VERSION="$(sed -n 's/^IMAGE_TAG=//p' .env)"
HTTPS_PORT="$(sed -n 's/^PROXY_HTTPS_PORT=//p' .env)"
SAVED="$(mktemp /opt/aiops/.env.before-https.XXXXXX)"
trap 'rm -f "$SAVED"' EXIT
cp -p .env "$SAVED"

go_back() {
  trap - ERR
  echo "HTTPS did not work: going back to the previous settings." >&2
  cat "$SAVED" > .env
  /opt/aiops/deploy.sh "$VERSION"
  exit 1
}
trap go_back ERR

set_env SITE_ADDRESS "$NAME"
if [[ -n "$OLD" ]]; then set_env REDIRECT_FROM "http://$OLD"; fi
/opt/aiops/deploy.sh "$VERSION"

# curl checks the certificate like a browser does.
for _ in $(seq 1 "$TRIES"); do
  if curl -fsS -m 5 -o /dev/null --connect-to "$NAME:443:127.0.0.1:${HTTPS_PORT:-443}" "https://$NAME/" 2>/dev/null; then
    echo "HTTPS works: https://$NAME/"
    exit 0
  fi
  sleep 3
done
go_back
