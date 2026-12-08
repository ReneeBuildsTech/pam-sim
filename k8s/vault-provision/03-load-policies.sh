#!/bin/bash
# 03-load-policies.sh — loads policies/*.hcl (already committed at the repo
# root, written for the host-based build) into this Vault instance. Another
# gap the pre-scope-session audit found: the HCL files existed and were
# accurate, but nothing ever ran `vault policy write` — it was done by hand
# during the original build and never scripted. Reused as-is here rather
# than duplicated under k8s/, since the policies themselves are
# deployment-target-agnostic (same least-privilege scoping applies whether
# the caller is a host-based AppRole login or a K8s-auth-authenticated pod).
set -euo pipefail

export VAULT_ADDR="${VAULT_ADDR:-https://127.0.0.1:8200}"
export VAULT_CACERT="${VAULT_CACERT:-$(dirname "$0")/../vault/certs/ca.crt}"

if [ -z "${VAULT_TOKEN:-}" ]; then
  echo "[ERROR] VAULT_TOKEN not set — export the root token from 00-init-vault.sh first." >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

for policy in pam-admin pam-readonly cpm-rotation; do
  vault policy write "$policy" "$REPO_ROOT/policies/$policy.hcl"
done

echo "[OK] Policies loaded: pam-admin, pam-readonly, cpm-rotation"
