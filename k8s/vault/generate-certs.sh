#!/bin/bash
# generate-certs.sh — TLS material for the in-cluster Vault listener.
#
# NOT the same certs as vault-config/certs/ (the host-based build's certs
# are SAN'd for localhost/127.0.0.1 only — they will NOT validate against
# vault-0.vault-internal.pam-sim.svc.cluster.local or the vault ClusterIP
# Service name, which is what pods actually connect to). This script mints
# a separate CA+cert pair scoped to the in-cluster names.
#
# Output lands in k8s/vault/certs/ (gitignored — see .gitignore addition),
# never committed. Run this once, then create the Secret manifests
# reference (vault-tls) directly from the output — this script does not
# call kubectl itself, so it works the same whether or not a cluster is
# reachable yet.
set -euo pipefail

OUT_DIR="$(dirname "$0")/certs"
mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 1825 \
  -out ca.crt -subj '/CN=PAM-Sim-K8s-CA/O=Lab/C=US'

openssl genrsa -out vault.key 2048
openssl req -new -key vault.key -out vault.csr -subj '/CN=vault.pam-sim.svc.cluster.local/O=Lab/C=US'
openssl x509 -req -in vault.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out vault.crt -days 365 -sha256 \
  -extfile <(printf 'subjectAltName=DNS:vault,DNS:vault.pam-sim,DNS:vault.pam-sim.svc,DNS:vault.pam-sim.svc.cluster.local,DNS:vault-0.vault-internal.pam-sim.svc.cluster.local,DNS:vault-internal,DNS:vault-internal.pam-sim.svc.cluster.local,DNS:localhost,IP:127.0.0.1')

chmod 600 ca.key vault.key

echo ""
echo "[*] Certs written to $OUT_DIR"
echo "[*] Create the Secret with:"
echo ""
echo "kubectl create secret generic vault-tls -n pam-sim \\"
echo "  --from-file=tls.crt=$OUT_DIR/vault.crt \\"
echo "  --from-file=tls.key=$OUT_DIR/vault.key \\"
echo "  --from-file=ca.crt=$OUT_DIR/ca.crt"
