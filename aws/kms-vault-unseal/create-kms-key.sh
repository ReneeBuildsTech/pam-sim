#!/bin/bash
# create-kms-key.sh — creates the AWS KMS CMK Vault's `seal "awskms"`
# stanza (k8s/vault/01-configmap.yaml) needs for auto-unseal.
#
# NOT RUN as part of this build pass. This is a real, billed AWS resource
# with a mandatory 7-30 day deletion waiting period if you ever decide to
# tear it down — that's a materially different kind of action than
# generating YAML/HCL locally, so it's left for you to run deliberately
# rather than folded into an unattended provisioning chain. See
# k8s/README.md "AWS KMS key — not yet created" for the full reasoning.
#
# Uses the same AWS_REGION / credential source as grc-access-ai's
# Bedrock/SNS calls (default profile, ~/.aws/credentials — us-east-1),
# per the confirmed decision to reuse that account rather than provision a
# separate one for this lab.
set -euo pipefail

REGION="${AWS_REGION:-us-east-1}"
ALIAS="alias/pam-sim-vault-unseal"

echo "[*] Creating KMS key in $REGION for Vault auto-unseal..."

KEY_ID="$(aws kms create-key \
  --region "$REGION" \
  --description "pam-sim Vault auto-unseal (K8s Wave 1)" \
  --tags TagKey=project,TagValue=pam-sim TagKey=purpose,TagValue=vault-auto-unseal \
  --query 'KeyMetadata.KeyId' --output text)"

aws kms create-alias \
  --region "$REGION" \
  --alias-name "$ALIAS" \
  --target-key-id "$KEY_ID"

echo ""
echo "[OK] Key created: $KEY_ID (alias: $ALIAS)"
echo ""
echo "Next steps (also NOT automated — same 'you run it, you watch it'"
echo "posture as 00-init-vault.sh's root token):"
echo "  1. Create a narrowly-scoped IAM user/policy with only kms:Encrypt,"
echo "     kms:Decrypt, kms:DescribeKey on this key (do NOT reuse the"
echo "     broader Bedrock/SNS credentials for this if you can avoid it)."
echo "  2. Put that IAM user's access key + this KEY_ID into"
echo "     k8s/secrets.env (gitignored) as AWS_ACCESS_KEY_ID /"
echo "     AWS_SECRET_ACCESS_KEY / VAULT_AWSKMS_KEY_ID."
echo "  3. Create the pam-sim-aws Secret — see k8s/README.md 'Creating the"
echo "     Secrets' for the exact command (it pulls specific keys out of"
echo "     k8s/secrets.env, not the whole file, since that file also holds"
echo "     the unrelated Grafana admin password)."
