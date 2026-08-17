#!/bin/bash
# provision-all.sh — runs 01 through 06 in order. Deliberately does NOT
# call 00-init-vault.sh — that step prints the root token once and must be
# watched and captured by a human, not chained into an unattended script.
#
# Prerequisites:
#   - kubectl configured against the target cluster
#   - kubectl port-forward svc/vault 8200:8200 -n pam-sim running
#   - VAULT_TOKEN exported (the root token from 00-init-vault.sh)
set -euo pipefail

if [ -z "${VAULT_TOKEN:-}" ]; then
  echo "[ERROR] VAULT_TOKEN not set. Run 00-init-vault.sh first, then:" >&2
  echo "  export VAULT_TOKEN=<root token you just captured>" >&2
  exit 1
fi

DIR="$(dirname "$0")"
for script in 01-enable-audit.sh 02-enable-kv-engine.sh 03-load-policies.sh \
              04-setup-kubernetes-auth.sh 05-setup-approle.sh 06-setup-kubernetes-role.sh; do
  echo ""
  echo "=== $script ==="
  bash "$DIR/$script"
done

echo ""
echo "[OK] Provisioning complete."
