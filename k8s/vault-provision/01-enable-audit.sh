#!/bin/bash
# 01-enable-audit.sh — codifies what was previously a one-off `vault audit
# enable` CLI command never captured in any script (per the pre-scope-session
# audit — logs/vault-audit.log existed and was populated, but nothing in the
# repo actually enabled it). Requires VAULT_TOKEN set to a token with
# sys/audit write access (root token from 00-init-vault.sh, for this
# one-time bootstrap step).
#
# file_path=/dev/stdout (not a file under /vault/data) is deliberate: there
# is no log-shipping stack in this wave (no Loki/Filebeat sidecar), so the
# only K8s-native place a request-body-including audit log is guaranteed to
# be readable is the container's own stdout, captured by `kubectl logs` and
# whatever node-level log capture already exists on this cluster. Revisit
# if/when a real log aggregator is added — mixing audit output into the
# same stream as vault's server logs is a lab-grade tradeoff, not a
# production one.
set -euo pipefail

export VAULT_ADDR="${VAULT_ADDR:-https://127.0.0.1:8200}"
export VAULT_CACERT="${VAULT_CACERT:-$(dirname "$0")/../vault/certs/ca.crt}"

if [ -z "${VAULT_TOKEN:-}" ]; then
  echo "[ERROR] VAULT_TOKEN not set — export the root token from 00-init-vault.sh first." >&2
  exit 1
fi

if vault audit list -format=json | grep -q '"file/"'; then
  echo "[*] File audit device already enabled — nothing to do."
  exit 0
fi

vault audit enable file file_path=/dev/stdout
echo "[OK] Audit device enabled — writing to container stdout."
