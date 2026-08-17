#!/bin/bash
# start_pam_sim.sh — PAM Simulation Environment Startup Wrapper

export VAULT_ADDR="https://127.0.0.1:8200"
export VAULT_CACERT="$HOME/pam-sim/vault-config/certs/ca.crt"

# Generate vault.hcl from template on first run (path is machine-specific,
# so the real file is gitignored — see vault-config/vault.hcl.example)
if [ ! -f "$HOME/pam-sim/vault-config/vault.hcl" ]; then
    echo "[*] Generating vault-config/vault.hcl from template..."
    sed "s|__PAM_SIM_HOME__|$HOME/pam-sim|g" \
        "$HOME/pam-sim/vault-config/vault.hcl.example" \
        > "$HOME/pam-sim/vault-config/vault.hcl"
fi

# Start Vault if not running
if ! pgrep vault > /dev/null; then
    echo "[*] Starting Vault server..."
    vault server -config=$HOME/pam-sim/vault-config/vault.hcl &
    sleep 3
else
    echo "[*] Vault process already running"
fi

# Unseal if sealed
if vault status 2>/dev/null | grep -q 'Sealed.*true'; then
    echo "[*] Unsealing Vault..."
    INIT_FILE="$HOME/pam-sim/vault-init.txt"
    vault operator unseal $(grep 'Unseal Key 1' "$INIT_FILE" | awk '{print $NF}')
    vault operator unseal $(grep 'Unseal Key 2' "$INIT_FILE" | awk '{print $NF}')
else
    echo "[*] Vault already unsealed"
fi

# Start Flask if not running
if ! pgrep -f 'web/app.py' > /dev/null; then
    echo "[*] Starting Flask dashboard..."
    cd $HOME/pam-sim/web && python3 app.py &
else
    echo "[*] Flask already running"
fi

echo ""
echo "[✓] PAM Simulation environment ready"
echo "    Vault:  https://127.0.0.1:8200"
echo "    Flask:  http://127.0.0.1:5000"
