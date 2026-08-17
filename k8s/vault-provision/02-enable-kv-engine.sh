#!/bin/bash
# 02-enable-kv-engine.sh — `vault secrets enable -path=pam kv-v2`. Same
# story as audit/policies: rotate_password.py and web/app.py have always
# assumed a `pam` KV v2 mount exists (mount_point="pam" is hardcoded in
# both), but no script anywhere ever created it — another one-off from the
# original build never captured as code.
set -euo pipefail

export VAULT_ADDR="${VAULT_ADDR:-https://127.0.0.1:8200}"
export VAULT_CACERT="${VAULT_CACERT:-$(dirname "$0")/../vault/certs/ca.crt}"

if [ -z "${VAULT_TOKEN:-}" ]; then
  echo "[ERROR] VAULT_TOKEN not set — export the root token from 00-init-vault.sh first." >&2
  exit 1
fi

if vault secrets list -format=json | grep -q '"pam/"'; then
  echo "[*] pam/ KV v2 mount already exists — nothing to do."
  exit 0
fi

vault secrets enable -path=pam -version=2 kv
echo "[OK] KV v2 secrets engine mounted at pam/"
