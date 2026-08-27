#!/bin/bash
# 00-init-vault.sh — one-time Vault initialization.
#
# Run this yourself, interactively, watching the terminal — it is NOT
# wired into provision-all.sh on purpose. The root token this prints
# exists ONLY in this command's stdout; nothing in this repo captures it,
# logs it, or writes it to a file anywhere (see k8s/README.md "Root token
# handling" for the full chain of custody). Copy it into your password
# manager the moment it prints, then close the terminal scrollback if it's
# somewhere persistent (tmux history, script(1) capture, etc).
#
# With seal "awskms" configured (01-configmap.yaml), `vault operator init`
# does NOT return unseal key shares — auto-unseal means there's nothing to
# unseal manually. It DOES still return recovery key shares (used only for
# rekey/recovery operations, not routine unseal) — same handling rule
# applies to those: your eyes and your password manager, never a file in
# this tree.
set -euo pipefail

export VAULT_ADDR="${VAULT_ADDR:-https://127.0.0.1:8200}"
export VAULT_CACERT="${VAULT_CACERT:-$(dirname "$0")/../vault/certs/ca.crt}"

echo "[*] Prerequisite: kubectl port-forward svc/vault 8200:8200 -n pam-sim"
echo "    running in another terminal, and VAULT_CACERT pointing at the"
echo "    CA from k8s/vault/generate-certs.sh."
echo ""

if vault status >/dev/null 2>&1; then
  echo "[*] Vault already initialized — nothing to do."
  echo "    (If you need a NEW root token: 'vault operator generate-root'"
  echo "    historically needed no pre-existing token at all — the recovery"
  echo "    key shares WERE the authorization. As of Vault 2.0.0, sys/generate-root"
  echo "    is authenticated by default (see Vault's 2.0.0 CHANGELOG, 'core:"
  echo "    sys/generate-root ... endpoints are now authenticated by default,"
  echo "    with the old unauthenticated behaviour enabled by setting ..."
  echo "    enable_unauthenticated_access to include ... generate-root')."
  echo "    NOT verified this pass whether the key-share ceremony itself still"
  echo "    counts as the required auth, or whether vault.hcl now also needs"
  echo "    enable_unauthenticated_access = [\"generate-root\"] added — confirm"
  echo "    against a live 2.0.4 instance before relying on this path to"
  echo "    recover access with no token in hand.)"
  exit 0
fi

echo "[*] Initializing Vault with 5 recovery key shares, threshold 3."
echo "[*] ROOT TOKEN AND RECOVERY KEYS PRINT BELOW — CAPTURE THEM NOW."
echo "[*] They are shown ONCE and are not retrievable after this command exits."
echo ""

vault operator init -recovery-shares=5 -recovery-threshold=3
