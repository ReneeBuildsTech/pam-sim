#!/bin/bash
# create-kms-iam-user.sh — creates a narrowly-scoped IAM user for
# pam-sim's Vault auto-unseal, per create-kms-key.sh's own step 1
# recommendation: don't reuse grc-access-ai's broader Bedrock/SNS
# credentials for KMS access.
#
# Requires the KMS key to already exist — pass its Key ID (not the
# alias) as the first argument.
#
# NOT run automatically as part of this build — same "you run it, you
# watch it" posture as create-kms-key.sh and 00-init-vault.sh.

set -euo pipefail

if [ -z "${1:-}" ]; then
  echo "Usage: $0 <kms-key-id>" >&2
  exit 1
fi

KEY_ID="$1"
REGION="${AWS_REGION:-us-east-1}"
USER_NAME="pam-sim-vault-unseal"
POLICY_NAME="pam-sim-vault-unseal-kms-only"

echo "[*] Fetching account ID for the KMS key ARN..."
ACCOUNT_ID="$(aws sts get-caller-identity --query 'Account' --output text)"
KEY_ARN="arn:aws:kms:${REGION}:${ACCOUNT_ID}:key/${KEY_ID}"

echo "[*] Creating IAM user: $USER_NAME"
aws iam create-user \
  --user-name "$USER_NAME" \
  --tags Key=project,Value=pam-sim Key=purpose,Value=vault-auto-unseal

echo "[*] Attaching inline policy scoped to ONLY this KMS key..."
cat > /tmp/pam-sim-kms-policy.json << 'POLICYEOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:DescribeKey"
      ],
      "Resource": "KEY_ARN_PLACEHOLDER"
    }
  ]
}
POLICYEOF
sed -i "s|KEY_ARN_PLACEHOLDER|${KEY_ARN}|" /tmp/pam-sim-kms-policy.json

aws iam put-user-policy \
  --user-name "$USER_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file:///tmp/pam-sim-kms-policy.json

rm -f /tmp/pam-sim-kms-policy.json

echo "[*] Creating access key for $USER_NAME..."
CREDS="$(aws iam create-access-key --user-name "$USER_NAME" \
  --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)"
ACCESS_KEY_ID="$(echo "$CREDS" | cut -f1)"
SECRET_ACCESS_KEY="$(echo "$CREDS" | cut -f2)"

echo ""
echo "[OK] IAM user created: $USER_NAME"
echo "     Policy: $POLICY_NAME (scoped to kms:Encrypt/Decrypt/DescribeKey on $KEY_ARN only)"
echo ""
echo "=============================================================="
echo "  ACCESS KEY — this is shown ONCE. Add to k8s/secrets.env now:"
echo "=============================================================="
echo "  AWS_ACCESS_KEY_ID=${ACCESS_KEY_ID}"
echo "  AWS_SECRET_ACCESS_KEY=${SECRET_ACCESS_KEY}"
echo "  VAULT_AWSKMS_KEY_ID=${KEY_ARN}"
echo "=============================================================="
echo ""
echo "Next: pull these specific keys into k8s/secrets.env manually."
echo "Do NOT commit these values anywhere, even temporarily."
