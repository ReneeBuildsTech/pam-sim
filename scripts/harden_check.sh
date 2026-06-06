#!/bin/bash
PASS=0; FAIL=0
check() { if eval "$2" &>/dev/null; then echo "[PASS] $1"; ((PASS++)); else echo "[FAIL] $1"; ((FAIL++)); fi; }

echo '===== PAM-SIM HARDENING CHECK ====='
check 'SELinux enforcing'           'sestatus | grep -q enforcing'
check 'Vault process running'        'pgrep vault'
check 'Vault unsealed'               'vault status 2>/dev/null | grep -q "Sealed.*false"'
check 'Firewall ssh open'            'sudo firewall-cmd --list-all | grep -q ssh'
check 'Firewall 8200 open'           'sudo firewall-cmd --list-all | grep -q 8200'
check 'Firewall 5000 open'           'sudo firewall-cmd --list-all | grep -q 5000'
check 'svc-deploy nologin shell'     'grep -q nologin /etc/passwd <<< $(grep svc-deploy /etc/passwd)'
check 'vault-init.txt chmod 600'     'test $(stat -c %a ~/pam-sim/vault-init.txt) = 600'
check '.vault_pass chmod 600'        'test $(stat -c %a ~/pam-sim/ansible/vault-pass/.vault_pass) = 600'
check 'TLS cert exists'              'test -f ~/pam-sim/vault-config/certs/vault.crt'
check 'rotation.hash exists'         'test -f ~/pam-sim/logs/rotation.hash'
check 'AppRole enabled'              'vault auth list 2>/dev/null | grep -q approle'

echo "==================================="
echo "Hardening Profile Summary: Passed: $PASS | Failed: $FAIL"
