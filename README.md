# PAM Simulation
## Privileged Access Management — HashiCorp Vault · AppRole · Ansible · TLS · Python

> Part of the [ReneeBuilds Identity & Compliance Platform](https://reneebuilds.com) — a full-lifecycle identity security and compliance engineering portfolio targeting financial services, healthcare, and federal contracting environments.

---

## What This Project Is

This project simulates a production-grade Privileged Access Management (PAM) environment equivalent to CyberArk EPV or BeyondTrust Password Safe — built entirely on open-source tooling with zero vendor licensing.

It solves the core PAM problem in regulated environments: **how do you protect privileged credentials, automate their rotation, and prove to an auditor that every access event was logged and tamper-evident?**

The answer is implemented here in working code across five layers: credential vaulting, machine identity, automated rotation, session auditing, and tamper-evident log integrity.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    PAM SIMULATION STACK                         │
│                                                                 │
│  ┌─────────────────────┐    ┌──────────────────────────────┐   │
│  │   HashiCorp Vault   │    │      Flask Audit Dashboard   │   │
│  │                     │    │                              │   │
│  │  KV Secrets Engine  │    │  Credential retrievals       │   │
│  │  AppRole Auth       │◄───│  Rotation history            │   │
│  │  HCL Policies       │    │  Session audit log           │   │
│  │  TLS HTTPS :8200    │    │  HTTPS :5000                 │   │
│  └──────────┬──────────┘    └──────────────────────────────┘   │
│             │                                                   │
│    ┌────────┴─────────┐                                         │
│    ▼                  ▼                                         │
│  Ansible          Python                                        │
│  Playbooks        Scripts                                       │
│  rotate_          rotate_                                       │
│  passwords.yml    password.py                                   │
│    │                  │                                         │
│    └────────┬─────────┘                                         │
│             ▼                                                   │
│     svc-deploy (RHEL 10)                                        │
│     /sbin/nologin shell                                         │
│     Managed service account                                     │
│                                                                 │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │                   AUDIT LAYER                            │   │
│  │  vault-audit.log · rotation.log · rotation.hash          │   │
│  │  ansible-rotation.log · session-index.log                │   │
│  │  SHA-256 tamper-evident checksums after every rotation   │   │
│  └──────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘

Transport: TLS (RSA-4096 CA · RSA-2048 server cert · SAN)
Auth:      AppRole (role_id + secret_id · token_ttl=20m · token_num_uses=10)
Secrets:   Ansible Vault AES256 · .gitignore exclusions
OS:        RHEL 10.2 · SELinux enforcing · firewalld
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| Secret Management | HashiCorp Vault 1.x — KV v2 secrets engine |
| Authentication | AppRole — wrapped secret_id, scoped policies |
| Automation | Ansible 2.x — playbooks for rotation and baseline enforcement |
| Scripting | Python 3.12 — hvac, requests, hashlib, subprocess |
| Session Auditing | Bash — script utility keystroke capture proxy |
| TLS | OpenSSL — RSA-4096 CA, RSA-2048 server cert, SAN |
| Web Dashboard | Flask — credential retrieval, rotation history, session audit |
| OS | RHEL 10.2 — SELinux enforcing, firewalld, systemd |
| Credential Encryption | Ansible Vault AES256 |
| Log Integrity | SHA-256 tamper-evident checksums |

---

## Enterprise Equivalents

| This Project | Enterprise Product |
|---|---|
| HashiCorp Vault KV engine | CyberArk EPV, BeyondTrust Password Safe |
| AppRole machine identity | CyberArk CPM service account authentication |
| Ansible rotation playbooks | CyberArk CPM automated password rotation |
| `session_proxy.sh` | CyberArk PSM privileged session management |
| `audit_report.py` | CyberArk PTA threat analytics reporting |
| `harden_check.sh` | CyberArk Hardening Guide compliance verification |

---

## Project Structure

```
pam-sim/
├── ansible/
│   ├── inventory/
│   │   └── hosts.ini               # Target host definitions
│   ├── playbooks/
│   │   ├── rotate_passwords.yml    # AppRole auth + credential rotation
│   │   └── enforce_vault_baseline.yml  # Vault health + firewall enforcement
│   └── vars/
│       └── vault_secrets.yml       # AES256 encrypted — role_id + secret_id
├── policies/
│   ├── pam-admin.hcl               # Read/write admin policy
│   ├── pam-readonly.hcl            # Read-only audit policy
│   └── cpm-rotation.hcl            # Scoped rotation-only policy
├── scripts/
│   ├── rotate_password.py          # Python rotation — AppRole auth, Vault write, SHA-256
│   ├── audit_report.py             # Forensic report aggregator
│   ├── session_proxy.sh            # Privileged session capture proxy
│   ├── harden_check.sh             # 12-point hardening verification
│   └── start_pam_sim.sh            # Environment startup and unseal wrapper
├── vault-config/
│   └── vault.hcl                   # Vault listener config — TLS, storage backend
├── web/
│   ├── app.py                      # Flask dashboard
│   └── templates/
│       ├── dashboard.html          # Audit dashboard UI
│       └── login.html              # Authentication page
├── COMPLIANCE.md                   # 44 controls — PCI DSS, SOX, NIST 800-53, ISO 27001, HIPAA
├── SECURITY_PLUS.md                # CompTIA Security+ SY0-701 domain mapping
├── PLATFORM.md                     # ReneeBuilds platform architecture overview
├── README.md                       # This file
└── .gitignore                      # Excludes vault-init.txt, vault-data/, certs/, logs/
```

---

## Key Features

**Credential Vaulting**
- Linux service account (`svc-deploy`) credentials stored in Vault KV v2
- Versioned secret history — every rotation creates a new version
- No plaintext credentials on disk anywhere in the repository

**AppRole Machine Identity**
- Eliminates hardcoded root tokens from all automation
- `role_id` + `secret_id` two-factor machine authentication
- Wrapped `secret_id` with 120-second TTL enforces immediate unwrap
- `token_ttl=20m`, `token_max_ttl=30m`, `token_num_uses=10` — automatic expiry

**Automated Credential Rotation**
- Python (`rotate_password.py`) — programmatic rotation with AppRole auth
- Ansible (`rotate_passwords.yml`) — orchestrated rotation with full playbook logging
- 24-character random passwords generated per rotation cycle
- Every rotation attempt logged regardless of success or failure

**Tamper-Evident Audit Trail**
- SHA-256 checksum of `rotation.log` generated after every rotation event
- Hash stored separately in `rotation.hash` — mismatch indicates tampering
- Vault audit device logs every API request and response
- Ansible rotation log captures orchestrated events with ISO8601 timestamps

**Privileged Session Management**
- `session_proxy.sh` intercepts SSH sessions via `script` utility
- Keystrokes and output streams captured to session index
- Complete forensic reconstruction of privileged session activity

**Hardening Verification**
- `harden_check.sh` validates 12 security controls in a single automated pass
- Checks: SELinux enforcing, Vault running, Vault unsealed, firewall rules, file permissions, TLS cert, AppRole enabled
- Result: 12/12 PASS — documented in session build log

---

## Compliance Coverage

44 controls mapped across 5 frameworks. See [COMPLIANCE.md](COMPLIANCE.md) for full control-by-control mapping with implementation evidence.

| Framework | Controls |
|---|---|
| PCI DSS v4.0 | 10 — Req 7, 8, 10, 12 |
| SOX ITGC | 6 — CC6.1, CC6.2, CC6.3, CC7.2, CC9.1, Section 404 |
| NIST SP 800-53 r5 | 14 — AC-2, AC-6, AC-17, IA-2, IA-5, IA-9, AU-2, AU-9, AU-14, SC-8, SC-12, SC-28, SI-2, SI-7 |
| ISO 27001:2022 | 8 — A.5.15, A.5.16, A.5.17, A.8.2, A.8.5, A.8.15, A.8.16, A.8.24 |
| HIPAA Security Rule | 6 — § 164.308(a)(1), (a)(3), (a)(5), § 164.312(a)(1), (b), (e)(1) |

---

## Quick Start

**Prerequisites:**
- RHEL 10 (or compatible) with Python 3.12, Ansible, OpenSSL
- HashiCorp Vault binary in PATH
- firewalld active

**1 — Generate TLS certificates:**
```bash
mkdir -p ~/pam-sim/vault-config/certs && cd ~/pam-sim/vault-config/certs
openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 1825 \
  -out ca.crt -subj '/CN=PAM-Lab-CA/O=Lab/C=US'
openssl genrsa -out vault.key 2048
openssl req -new -key vault.key -out vault.csr -subj '/CN=localhost/O=Lab/C=US'
openssl x509 -req -in vault.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -out vault.crt -days 365 -sha256 \
  -extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1')
chmod 600 vault.key
```

**2 — Start Vault:**
```bash
export VAULT_ADDR="https://127.0.0.1:8200"
export VAULT_CACERT="$HOME/pam-sim/vault-config/certs/ca.crt"
vault server -config=$HOME/pam-sim/vault-config/vault.hcl &
vault operator init -key-shares=5 -key-threshold=2
```

**3 — Or restore existing environment:**
```bash
bash ~/pam-sim/scripts/start_pam_sim.sh
```

**4 — Verify hardening:**
```bash
bash ~/pam-sim/scripts/harden_check.sh
```

**5 — Run audit report:**
```bash
python3 ~/pam-sim/scripts/audit_report.py
```

---

## Hardening Results

```
===== PAM-SIM HARDENING CHECK =====
[PASS] SELinux enforcing
[PASS] Vault process running
[PASS] Vault unsealed
[PASS] Firewall ssh open
[PASS] Firewall 8200 open
[PASS] Firewall 5000 open
[PASS] svc-deploy nologin shell
[PASS] vault-init.txt chmod 600
[PASS] .vault_pass chmod 600
[PASS] TLS cert exists
[PASS] rotation.hash exists
[PASS] AppRole enabled
===================================
Hardening Profile Summary: Passed: 12 | Failed: 0
```

---

## Future Improvements — Production Delta

The following changes would be made when staging this environment in a production enterprise setting:

**Asymmetric Secret Pattern** — Replace symmetric password rotation with HashiCorp Vault's Dynamic SSH Secrets Engine; eliminate static passwords entirely in favor of ephemeral asymmetric key injection per session.

**Multi-Node High Availability** — Migrate single-node file storage backend to an integrated Raft consensus cluster with explicit `retry_join` stanzas; eliminates single point of failure at the Vault layer.

**Externalized Reverse Proxy** — Pull Flask dashboard off raw local ports and place behind Nginx or HAProxy with strict TLS cipher suites (`ECDHE-ECDSA-AES256-GCM-SHA384`) and HTTP Strict Transport Security (HSTS) headers.

**Ansible Collections** — Refactor ad-hoc playbooks into modular, reusable roles using `community.hashicorp` collections; eliminates raw `uri` task dependencies and improves maintainability at scale.

**HSM Integration** — Migrate Vault unseal from manual key shares to AWS KMS or a hardware security module for auto-unseal in production; eliminates dependency on `vault-init.txt` key file.

---

## Security Notes

- `vault-init.txt` (unseal keys + root token) is excluded from version control via `.gitignore` — **never commit this file**
- `vault-data/` (Vault backend storage) is excluded — contains live secret material
- `ansible/vault-pass/` is excluded — contains Ansible Vault decryption key
- `vault-config/certs/*.key` is excluded — contains TLS private keys
- `ansible/vars/vault_secrets.yml` is committed encrypted (AES256) — never edit without `ansible-vault`
- All credentials in automation use AppRole scoped tokens — no root token in any script or playbook

---

## Build Log

Session journals documenting the complete build process, dependency resolution, issue troubleshooting, and milestone timestamps are included in this repository. See `SESSION_1_JOURNAL.md` and `SESSION_2_JOURNAL.md`.

---

## Platform Context

This project is **P2** of the ReneeBuilds Identity & Compliance Platform. See [PLATFORM.md](PLATFORM.md) for the full platform architecture and how this project connects to P1 (Keycloak IAM), P3 (Okta SIEM), P4 (IAM Policy Auditor), GRC1 (Access Certification), and GRC2 (Compliance Monitor).

---

*Built on RHEL 10.2 · HashiCorp Vault · Ansible · Python 3.12 · Open-source tooling only · No vendor licensing required*
