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
VAULT_TOKEN_FILE = os.getenv("VAULT_TOKEN_FILE", "/vault/secrets/token")
SECRET_PATH   = "pam/data/linux/svc-deploy"
LINUX_USER    = "svc-deploy"
# Overridable because Path.home() doesn't resolve to anything meaningful
# (or writable) inside the K8s CronJob's container — see k8s/README.md
# "rotation.log/rotation.hash don't carry over" for why this file's
# tamper-evidence value doesn't survive the pod being ephemeral even once
# this is set correctly.
LOG_FILE      = Path(os.getenv("PAM_SIM_LOG_FILE", str(Path.home() / "pam-sim/logs/rotation.log")))
LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

# "host" (default) rotates the real Linux account via chpasswd, same as the
# original build. "k8s" skips it — there is no OS account to rotate inside
# a pod, and the K8s CronJob (k8s/rotation-cronjob/) sets this explicitly.
# Vault-side rotation logic is identical either way.
PAM_SIM_TARGET = os.getenv("PAM_SIM_TARGET", "host")

PUSHGATEWAY_URL = os.getenv("PUSHGATEWAY_URL")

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

def push_rotation_metric(result):
    # Best-effort only — a Pushgateway outage should never fail a rotation
    # that otherwise succeeded. Silently no-ops if PUSHGATEWAY_URL isn't
    # set (host-based runs) or prometheus_client isn't installed (it's not
    # a dependency of the host-based script — only k8s/rotation-cronjob/'s
    # container image installs it).
    if not PUSHGATEWAY_URL:
        return
    try:
        from prometheus_client import CollectorRegistry, Counter, push_to_gateway
        registry = CollectorRegistry()
        counter = Counter(
            "pam_sim_rotation_total", "svc-deploy rotation attempts",
            ["result"], registry=registry
        )
        counter.labels(result=result).inc()
        push_to_gateway(PUSHGATEWAY_URL, job="rotate_password", registry=registry)
    except Exception as e:
        logging.warning(f"Pushgateway metric push failed (non-fatal): {e}")

def get_vault_client():
    # Agent Injector path: the sidecar authenticates to Vault via the
    # Kubernetes auth method and writes the resulting token to a file
    # (vault.hashicorp.com/agent-inject-token annotation on the CronJob's
    # pod template) — no role_id/secret_id anywhere in K8s. Falls back to
    # AppRole for the host-based path, unchanged from the original build.
    client = hvac.Client(url=VAULT_ADDR, verify=VAULT_CACERT)
    token_path = Path(VAULT_TOKEN_FILE)
    if token_path.exists():
        client.token = token_path.read_text().strip()
    else:
        if not VAULT_ROLE_ID or not VAULT_SECRET_ID:
            raise RuntimeError(
                "Neither an Injector token file nor VAULT_ROLE_ID / "
                "VAULT_SECRET_ID are available — populate .env (see "
                ".env.example) before running."
            )
        client.auth.approle.login(role_id=VAULT_ROLE_ID, secret_id=VAULT_SECRET_ID)

    if not client.is_authenticated():
        raise RuntimeError("Vault authentication failed")
    return client

def main():
    try:
        client = get_vault_client()

        new_password = generate_password()
        if PAM_SIM_TARGET == "host":
            update_linux_password(LINUX_USER, new_password)
        update_vault(client, new_password)
        logging.info(f"ROTATE {LINUX_USER} SUCCESS")
        append_tamper_safeguard(LOG_FILE)
        push_rotation_metric("success")
        print(f"[OK] Password rotated for {LINUX_USER}")
    except Exception as e:
        logging.error(f"ROTATE {LINUX_USER} FAILED — {e}")
        push_rotation_metric("failure")
        print(f"[ERROR] {e}")

if __name__ == "__main__":
    main()
