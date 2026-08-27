#!/bin/bash
# session_proxy.sh — PSM Session Recording Simulation (host-based only).
#
# svc-deploy now has /sbin/nologin (ansible/playbooks/enforce_vault_baseline.yml
# — fixed to match what README/COMPLIANCE.md always claimed), so the
# default target below is no longer actually SSH-able. This script still
# works against any OTHER interactively-shelled account passed as $1; it's
# left as-is rather than removed since it's still a valid host-based demo
# of the technique. For the K8s target, this approach is explicitly NOT
# carried forward — see k8s/audit/audit-policy.yaml and k8s/README.md
# "session_proxy.sh does not translate to K8s" for the lighter-weight
# kubectl-exec-audit replacement and why it's not full parity.

TARGET_USER="${1:-svc-deploy}"
TARGET_HOST="${2:-localhost}"
SESSION_ID="SES-$(date +%Y%m%d%H%M%S)-$$"
SESSION_DIR="$HOME/pam-sim/logs/sessions"
INDEX_LOG="$SESSION_DIR/session-index.log"

mkdir -p "$SESSION_DIR"

echo "$(date -Iseconds) SESSION_START $SESSION_ID user=$TARGET_USER host=$TARGET_HOST" >> "$INDEX_LOG"

echo "[PSM] Session $SESSION_ID started — recording active"
echo "[PSM] Connecting as $TARGET_USER@$TARGET_HOST"

script -t 2>"$SESSION_DIR/$SESSION_ID.timing" \
       -a "$SESSION_DIR/$SESSION_ID.log" \
       ssh "$TARGET_USER@$TARGET_HOST"

echo "$(date -Iseconds) SESSION_END $SESSION_ID user=$TARGET_USER host=$TARGET_HOST" >> "$INDEX_LOG"
echo "[PSM] Session $SESSION_ID ended — recording saved"
