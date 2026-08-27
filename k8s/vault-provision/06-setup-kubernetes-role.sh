#!/bin/bash
# 06-setup-kubernetes-role.sh — binds the Kubernetes auth method to the
# pam-rotation-k8s Vault role, scoped to exactly one ServiceAccount in
# exactly one namespace. This is the role the rotate_password CronJob
# (k8s/rotation-cronjob/) actually authenticates as, via the Agent
# Injector — no role_id/secret_id anywhere for this consumer, unlike
# 05-setup-approle.sh's host-based equivalent.
set -euo pipefail

export VAULT_ADDR="${VAULT_ADDR:-https://127.0.0.1:8200}"
export VAULT_CACERT="${VAULT_CACERT:-$(dirname "$0")/../vault/certs/ca.crt}"

if [ -z "${VAULT_TOKEN:-}" ]; then
  echo "[ERROR] VAULT_TOKEN not set — export the root token from 00-init-vault.sh first." >&2
  exit 1
fi

vault write auth/kubernetes/role/pam-rotation-k8s \
  bound_service_account_names=rotate-password \
  bound_service_account_namespaces=pam-sim \
  policies=cpm-rotation \
  audience=https://kubernetes.default.svc.cluster.local \
  ttl=20m

echo "[OK] Kubernetes auth role 'pam-rotation-k8s' bound to ServiceAccount"
echo "     rotate-password in namespace pam-sim, policy cpm-rotation."
