#!/usr/bin/env bash
# Create the network and the VM for the AIOps IoT stack from OCI Cloud Shell (OCI CLI is
# pre-authenticated there). Safe to re-run: existing resources with the same names are reused, and
# firewall or route rules that were already set up (for example SSH limited to your address) are kept.
#
#   curl -fsSL https://raw.githubusercontent.com/haythamelamin70-png/aiops-secure-iot/main/deploy/oci-cloudshell-create.sh \
#     | bash -s -- 'ssh-ed25519 AAAA... comment'
#
# Set ADMIN_CIDR to your trusted public IPv4 CIDR for a new security list.
# Optional env: COMPARTMENT_ID (default: tenancy root), SHAPE (VM.Standard.A1.Flex), OCPUS (2), MEMORY_GB (12)
set -euo pipefail

SSH_PUB="${1:?usage: oci-cloudshell-create.sh '<ssh public key>'}"
C="${COMPARTMENT_ID:-${OCI_TENANCY:?OCI_TENANCY not set - run this in OCI Cloud Shell or set COMPARTMENT_ID}}"
NAME="${NAME:-aiops-iot}"
SHAPE="${SHAPE:-VM.Standard.A1.Flex}"
OCPUS="${OCPUS:-2}"
MEMORY_GB="${MEMORY_GB:-12}"
REPO_RAW="https://raw.githubusercontent.com/haythamelamin70-png/aiops-secure-iot/main"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

log() { printf '\n==> %s\n' "$*"; }
first() {  # first <oci args...>: run a list query, print the first value or nothing
  local out
  out="$(oci "$@" --raw-output 2>/dev/null || true)"
  [[ "$out" == "None" || "$out" == "null" ]] && out=""
  printf '%s' "$out"
}

# Refuse missing or unrestricted admin rules before making any cloud changes.
if ! python3 -c 'import ipaddress,sys; n=ipaddress.IPv4Network(sys.argv[1]); sys.exit(n.prefixlen == 0)' "${ADMIN_CIDR:-}" 2>/dev/null; then
  echo "Set ADMIN_CIDR to your trusted public IPv4 address/range (not 0.0.0.0/0)." >&2
  exit 1
fi
log "Region ${OCI_REGION:-?}, compartment ${C}"

# ------------------------------------------------------------------ VCN
VCN="$(first network vcn list -c "$C" --display-name "${NAME}-vcn" --lifecycle-state AVAILABLE --query 'data[0].id')"
if [[ -z "$VCN" ]]; then
  log "Creating VCN ${NAME}-vcn"
  VCN="$(oci network vcn create -c "$C" --display-name "${NAME}-vcn" --cidr-blocks '["10.20.0.0/16"]' \
        --dns-label aiopsvcn --wait-for-state AVAILABLE --query 'data.id' --raw-output)"
fi

IGW="$(first network internet-gateway list -c "$C" --vcn-id "$VCN" --query 'data[0].id')"
if [[ -z "$IGW" ]]; then
  log "Creating internet gateway"
  IGW="$(oci network internet-gateway create -c "$C" --vcn-id "$VCN" --is-enabled true \
        --display-name "${NAME}-igw" --wait-for-state AVAILABLE --query 'data.id' --raw-output)"
fi

RT="$(oci network vcn get --vcn-id "$VCN" --query 'data."default-route-table-id"' --raw-output)"
SL="$(oci network vcn get --vcn-id "$VCN" --query 'data."default-security-list-id"' --raw-output)"

ROUTES="$(oci network route-table get --rt-id "$RT" --query 'data."route-rules"')"
if [[ "$ROUTES" == *'"0.0.0.0/0"'* ]]; then
  log "Keeping the existing internet route"
else
  log "Routing 0.0.0.0/0 through the internet gateway"
  oci network route-table update --rt-id "$RT" --force --wait-for-state AVAILABLE >/dev/null \
    --route-rules "[{\"destination\":\"0.0.0.0/0\",\"destinationType\":\"CIDR_BLOCK\",\"networkEntityId\":\"${IGW}\"}]"
fi

cat > "$WORK/ingress.json" <<EOF
[
  {"source": "${ADMIN_CIDR:-}", "protocol": "6", "isStateless": false, "description": "SSH",
   "tcpOptions": {"destinationPortRange": {"min": 22, "max": 22}}},
  {"source": "0.0.0.0/0", "protocol": "6", "isStateless": false, "description": "HTTP dashboard/API",
   "tcpOptions": {"destinationPortRange": {"min": 80, "max": 80}}},
  {"source": "0.0.0.0/0", "protocol": "6", "isStateless": false, "description": "HTTPS dashboard/API",
   "tcpOptions": {"destinationPortRange": {"min": 443, "max": 443}}},
  {"source": "0.0.0.0/0", "protocol": "1", "isStateless": false, "description": "Path MTU discovery",
   "icmpOptions": {"type": 3, "code": 4}}
]
EOF
# A new OCI security list only opens SSH, so a rule for port 80 means it was set up before.
RULES="$(oci network security-list get --security-list-id "$SL" --query 'data."ingress-security-rules"')"
if grep -Eq '"min": *80([^0-9]|$)' <<<"$RULES"; then
  log "Keeping the existing security list rules"
else
  log "Security list: allow restricted SSH, public HTTP/HTTPS"
  oci network security-list update --security-list-id "$SL" --force --wait-for-state AVAILABLE >/dev/null \
    --ingress-security-rules "file://$WORK/ingress.json" \
    --egress-security-rules '[{"destination":"0.0.0.0/0","protocol":"all","isStateless":false}]'
fi

SUBNET="$(first network subnet list -c "$C" --vcn-id "$VCN" --display-name "${NAME}-public-subnet" --query 'data[0].id')"
if [[ -z "$SUBNET" ]]; then
  log "Creating public subnet"
  SUBNET="$(oci network subnet create -c "$C" --vcn-id "$VCN" --display-name "${NAME}-public-subnet" \
           --cidr-block 10.20.1.0/24 --dns-label public --wait-for-state AVAILABLE --query 'data.id' --raw-output)"
fi

# ------------------------------------------------------------------ instance
INSTANCE=""
for STATE in RUNNING STARTING PROVISIONING STOPPING STOPPED; do
  INSTANCE="$(first compute instance list -c "$C" --display-name "${NAME}-vm" --lifecycle-state "$STATE" --query 'data[0].id')"
  [[ -n "$INSTANCE" ]] && break
done
if [[ -n "$INSTANCE" && "$STATE" == STOP* ]]; then
  echo "${NAME}-vm already exists but is ${STATE}. Start it in the OCI console instead of creating a second VM." >&2
  exit 1
fi
if [[ -z "$INSTANCE" ]]; then
  IMAGE="$(oci compute image list -c "$C" --operating-system "Canonical Ubuntu" --operating-system-version "24.04" \
          --shape "$SHAPE" --sort-by TIMECREATED --sort-order DESC --query 'data[0].id' --raw-output)"
  log "Image: $(oci compute image get --image-id "$IMAGE" --query 'data."display-name"' --raw-output)"
  printf '%s\n' "$SSH_PUB" > "$WORK/key.pub"
  curl -fsSL "$REPO_RAW/deploy/cloud-init-console.yaml" -o "$WORK/cloud-init.yaml"

  SHAPE_CONFIG=()
  [[ "$SHAPE" == *Flex ]] && SHAPE_CONFIG=(--shape-config "{\"ocpus\":${OCPUS},\"memoryInGBs\":${MEMORY_GB}}")

  # Arm A1 capacity varies per availability domain: try each one.
  for AD in $(oci iam availability-domain list -c "$C" --query 'data[].name' --raw-output | tr -d '[]",'); do
    log "Launching ${NAME}-vm (${SHAPE}) in ${AD}"
    if INSTANCE="$(oci compute instance launch -c "$C" --availability-domain "$AD" --display-name "${NAME}-vm" \
          --shape "$SHAPE" "${SHAPE_CONFIG[@]}" --image-id "$IMAGE" --subnet-id "$SUBNET" \
          --assign-public-ip true --hostname-label aiops --boot-volume-size-in-gbs 50 \
          --ssh-authorized-keys-file "$WORK/key.pub" --user-data-file "$WORK/cloud-init.yaml" \
          --wait-for-state RUNNING --max-wait-seconds 900 --query 'data.id' --raw-output)"; then
      break
    fi
    INSTANCE=""
    echo "Launch in ${AD} failed (often 'Out of host capacity' for A1); trying the next availability domain."
  done
  if [[ -z "$INSTANCE" ]]; then
    echo "Could not launch ${SHAPE} in any availability domain. Retry later or run with SHAPE=VM.Standard.E4.Flex OCPUS=1 MEMORY_GB=8." >&2
    exit 1
  fi
fi

IP="$(oci compute instance list-vnics --instance-id "$INSTANCE" --query 'data[0]."public-ip"' --raw-output)"
cat <<EOF

==> Done
Instance:   ${INSTANCE}
Public IP:  ${IP}
Dashboard:  http://${IP}   (ready ~10 min after boot; the VM builds the images)
SSH:        ssh -i ~/.ssh/aiops_oci ubuntu@${IP}
Progress:   ssh ... 'sudo tail -f /var/log/aiops-bootstrap.log'
Admin token: ssh ... 'sudo grep ADMIN_TOKEN /opt/aiops/.env'
EOF
