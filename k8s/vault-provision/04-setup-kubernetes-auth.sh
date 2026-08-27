#!/bin/bash
# 04-setup-kubernetes-auth.sh — enables and configures the Kubernetes auth
# method. This is the piece the Agent Injector pattern cannot function
# without: the injector's sidecar authenticates to Vault by presenting the
# injected pod's own service account token, and Vault validates that token
# by calling the K8s TokenReview API as the `vault` ServiceAccount (bound
# to system:auth-delegator in k8s/vault/00-serviceaccount-rbac.yaml).
#
# token_reviewer_jwt and kubernetes_ca_cert are pulled live from the
# cluster via kubectl (requires kubectl configured against the target
# cluster) rather than hand-copied, so this stays re-runnable if the
# vault ServiceAccount's token is ever rotated. kubernetes_host points at
# the in-cluster API server address — that value is only ever evaluated
# by Vault itself (running inside the cluster), not by this script, so it
# resolves correctly even though this script runs from an operator's
# machine against a port-forwarded Vault.
set -euo pipefail

export VAULT_ADDR="${VAULT_ADDR:-https://127.0.0.1:8200}"
export VAULT_CACERT="${VAULT_CACERT:-$(dirname "$0")/../vault/certs/ca.crt}"

if [ -z "${VAULT_TOKEN:-}" ]; then
  echo "[ERROR] VAULT_TOKEN not set — export the root token from 00-init-vault.sh first." >&2
  exit 1
fi

if ! vault auth list -format=json | grep -q '"kubernetes/"'; then
  vault auth enable kubernetes
fi

REVIEWER_JWT="$(kubectl create token vault -n pam-sim --duration=87600h)"
CA_CERT="$(kubectl get secret -n pam-sim \
  "$(kubectl get serviceaccount vault -n pam-sim -o jsonpath='{.secrets[0].name}' 2>/dev/null || echo '')" \
  -o jsonpath='{.data.ca\.crt}' 2>/dev/null | base64 -d || true)"

if [ -z "$CA_CERT" ]; then
  # K8s 1.24+ no longer auto-creates a Secret per ServiceAccount — read the
  # cluster CA from any pod's projected token mount instead. kube-root-ca.crt
  # is the standard ConfigMap every namespace gets automatically.
  CA_CERT="$(kubectl get configmap kube-root-ca.crt -n pam-sim -o jsonpath='{.data.ca\.crt}')"
fi

vault write auth/kubernetes/config \
  token_reviewer_jwt="$REVIEWER_JWT" \
  kubernetes_host="https://kubernetes.default.svc" \
  kubernetes_ca_cert="$CA_CERT"

echo "[OK] Kubernetes auth method enabled and configured."
echo "[*]  Next: 06-setup-kubernetes-role.sh to bind it to a Vault policy."
