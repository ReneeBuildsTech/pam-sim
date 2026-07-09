#!/usr/bin/env python3
import hvac
import os
import secrets
import string
import subprocess
import logging
from datetime import date
from pathlib import Path
from dotenv import load_dotenv

# ── Config ────────────────────────────────────────────────────────────────────
load_dotenv()

VAULT_ADDR    = os.getenv("VAULT_ADDR", "https://127.0.0.1:8200")
VAULT_ROLE_ID = os.getenv("VAULT_ROLE_ID")
VAULT_SECRET_ID = os.getenv("VAULT_SECRET_ID")
VAULT_CACERT  = os.getenv("VAULT_CACERT", "/etc/vault.d/vault.crt")
SECRET_PATH   = "pam/data/linux/svc-deploy"
LINUX_USER    = "svc-deploy"
LOG_FILE      = Path.home() / "pam-sim/logs/rotation.log"

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)

def generate_password(length=24):
    alphabet = string.ascii_letters + string.digits + "!@#$%"
    return "".join(secrets.choice(alphabet) for _ in range(length))

def update_linux_password(username, password):
    result = subprocess.run(
        ["sudo", "chpasswd"],
        input=f"{username}:{password}",
        capture_output=True,
        text=True
    )
    if result.returncode != 0:
        raise RuntimeError(f"chpasswd failed: {result.stderr}")

def update_vault(client, password):
    client.secrets.kv.v2.create_or_update_secret(
        path="linux/svc-deploy",
        mount_point="pam",
        secret={
            "username":     LINUX_USER,
            "password":     password,
            "hostname":     "localhost",
            "platform":     "RHEL10",
            "last_rotated": date.today().isoformat()
        }
    )

import hashlib
def append_tamper_safeguard(log_path):
    p = Path(log_path)
    if p.exists():
        content = p.read_bytes()
        chk = hashlib.sha256(content).hexdigest()
        with open(p.parent / 'rotation.hash', 'w') as f:
            f.write(f"{chk}\n")

def main():
    try:
        if not VAULT_ROLE_ID or not VAULT_SECRET_ID:
            raise RuntimeError(
                "VAULT_ROLE_ID / VAULT_SECRET_ID not set — populate .env "
                "(see .env.example) before running."
            )

        client = hvac.Client(url=VAULT_ADDR, verify=VAULT_CACERT)
        client.auth.approle.login(role_id=VAULT_ROLE_ID, secret_id=VAULT_SECRET_ID)

        if not client.is_authenticated():
            raise RuntimeError("Vault AppRole authentication failed")

        new_password = generate_password()
        update_linux_password(LINUX_USER, new_password)
        update_vault(client, new_password)
        logging.info(f"ROTATE {LINUX_USER} SUCCESS")
        append_tamper_safeguard(LOG_FILE)
        print(f"[OK] Password rotated for {LINUX_USER}")
    except Exception as e:
        logging.error(f"ROTATE {LINUX_USER} FAILED — {e}")
        print(f"[ERROR] {e}")

if __name__ == "__main__":
    main()
