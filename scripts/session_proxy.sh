#!/bin/bash
# session_proxy.sh — PSM Session Recording Simulation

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
