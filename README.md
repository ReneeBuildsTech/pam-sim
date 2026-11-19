# pam-sim — PAM Simulation: Privileged Access Management

> **Portfolio context:** This project is part of the [ReneeBuilds Identity & Compliance Platform](https://reneebuilds.com).
> Previous: [keycloak-iam-lab](https://github.com/ReneeBuildsTech/keycloak-iam-lab) · Next: [okta-aws-siem-stage2](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2)
> pam-sim is my privileged credential vaulting and session auditing project. The original build runs on one RHEL 10 host with open-source tooling and no AWS dependency. The k3s build described under Waves 1 and 2 uses an AWS KMS key for auto-unseal.

---

## Portfolio Summary

In regulated environments the question is whether privileged credentials are vaulted, rotated and auditable. pam-sim is my attempt at all three on one lab host: HashiCorp Vault stores privileged credentials behind AppRole machine identity, Ansible and Python orchestrate automated rotation with full playbook logging, a `script`-based session proxy records the text of sessions that go through `session_proxy.sh`, and a SHA-256 checksum after each rotation lets me detect edits to `rotation.log`. A Flask audit dashboard surfaces credential retrievals, rotation history, and session logs without exposing secrets to the UI layer.

I built this to learn how the pieces of a PAM tool fit together, using open-source tooling and no vendor licenses. It covers vaulting, rotation and session capture on one lab host. It isn't a replacement for CyberArk or BeyondTrust, and Known Limitations lists what's missing.

**Key capabilities:**
- **Credential vaulting** — `svc-deploy` Linux service account credentials stored in Vault KV v2; versioned history; no plaintext on disk
- **AppRole machine identity** — scripts and playbooks authenticate with AppRole, not the root token; wrapped `secret_id` with 120-second TTL; `token_num_uses=10` automatic expiry
- **Automated rotation** — Python and Ansible dual-path rotation; 24-character random passwords; every attempt logged regardless of outcome
- **Tamper-evident audit trail** — SHA-256 checksum of `rotation.log` after every event; hash stored separately in `rotation.hash`
- **Privileged session capture** — `session_proxy.sh` records the text stream of SSH sessions routed through it with `script`; no video replay, not protocol-aware
- **Hardening verification** — `harden_check.sh` validates 12 security controls in a single automated pass; all 12 passed on the run shown under Hardening Results

---

## Threat Model

**Adversary:** An insider threat or external attacker who has gained access to the RHEL 10 host and is attempting to extract privileged service account credentials, replay a stale session token, or tamper with the audit trail to cover lateral movement.

**Attack vectors addressed:**
- Plaintext credential exposure — addressed by Vault KV v2: the `svc-deploy` password isn't written to disk outside Vault's backend. `vault-init.txt` (unseal keys and root token) is on disk, chmod 600 and gitignored; see Manual unseal.
- Root token abuse — reduced: scripts and playbooks use AppRole, and none holds the root token. The root token still exists in `vault-init.txt`.
- Stale token reuse — mitigated by `token_ttl=20m`, `token_max_ttl=30m`, `token_num_uses=10`
- Wrapped secret interception — `secret_id` wrapped with 120-second TTL; unwrap window too short for intercept-and-replay
- Audit trail tampering — SHA-256 checksum mismatch on `rotation.hash` is a tamper indicator; Vault audit device logs every API call. `rotation.hash` sits beside `rotation.log` on the same host, so someone with write access to both can change both.

**Detection boundary:** pam-sim enforces access at the Vault API layer (AppRole, scoped policies) and logs it. The original host build keeps its audit logs local. In the k3s build, Vault's audit events are shipped hourly to the shared S3 data lake and are queryable in Athena, and the same hourly batch on the VM that runs Vault checks them against eight alert rules and publishes hits to an SNS topic. Those alerts are not real-time. If the VM is off, nothing ships and nothing alerts, and a late or missed rotation is not detected. Planned: a lake-side heartbeat for shipper silence (which would also catch a missed rotation) and scheduled queries (Athena, Lambda, SNS). I haven't correlated these events with the Okta or CloudTrail data; that would be a time-window correlation, after a CloudTrail table exists.

**Out of scope:** Network-layer intrusion detection, lateral movement beyond the RHEL 10 host, and Vault HA failover (documented in Known Limitations).

---

## Simulated Environment Scope

> **CDE Boundary Definition** *(PCI DSS Req 12.5.2)*

| Scope Element | Simulated Value | Production Equivalent |
|---|---|---|
| Privileged account | `svc-deploy` — Linux service account, `/sbin/nologin` shell | Production service accounts for CDE-adjacent automation |
| Vault backend | Single-node file storage on RHEL 10 VM | Raft HA cluster with integrated storage; 3-node minimum |
| Secret engine | KV v2 — static password rotation | Dynamic Secrets Engine — ephemeral SSH keys per session |
| Auth method | AppRole — `role_id` + `secret_id` | AppRole + Vault Agent sidecar for containerized workloads |
| TLS | Self-signed RSA-4096 CA + RSA-2048 server cert with SAN | PKI Secrets Engine issuing short-lived certificates |
| Network boundary | localhost — `127.0.0.1:8200` | Vault behind internal load balancer; no public endpoint |
| Session audit | `script` utility keystroke capture on RHEL 10 | CyberArk PSM — protocol-aware session recording with video replay |

**Mock data:** `svc-deploy` is a real RHEL 10 service account created during deployment. Vault is seeded with an initial credential during provisioning. Rotation runs generate versioned KV history that serves as the primary demo artifact.

```bash
# Verify seeded credential and rotation history
export VAULT_ADDR="https://127.0.0.1:8200"
export VAULT_CACERT="$HOME/pam-sim/vault-config/certs/ca.crt"
vault kv get -mount=pam linux/svc-deploy
vault kv metadata get -mount=pam linux/svc-deploy
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    PAM SIMULATION STACK                         │
│                      RHEL 10.2 · Hyper-V                        │
│                                                                 │
│  ┌─────────────────────┐    ┌──────────────────────────────┐    │
│  │   HashiCorp Vault   │    │      Flask Audit Dashboard   │    │
│  │                     │    │                              │    │
│  │  KV Secrets Engine  │    │  Credential retrievals       │    │
│  │  AppRole Auth       │◄───│  Rotation history            │    │
│  │  HCL Policies       │    │  Session audit log           │    │
│  │  TLS HTTPS :8200    │    │  HTTPS :5000                 │    │
│  └──────────┬──────────┘    └──────────────────────────────┘    │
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

Compliance controls: PCI DSS v4.0 Req 7 · Req 8 · Req 10 · Req 12 · NIST AC-2 · AC-6 · AU-9 · AU-14 · IA-5 · SC-8 · SC-12 · SI-7

---

## Component Breakdown

- **Vault server** (`vault-config/vault.hcl`) — TLS listener on `:8200`; file storage backend; audit device writing to `vault-audit.log`; configured via HCL.
- **HCL policies** (`policies/`) — `pam-admin.hcl` (read/write); `pam-readonly.hcl` (read-only audit); `cpm-rotation.hcl` (rotation-only scoped to `pam/data/linux/svc-deploy` and `pam/metadata/linux/svc-deploy`).
- **Python rotator** (`scripts/rotate_password.py`) — AppRole authentication; 24-character random password generation; Vault KV v2 write; SHA-256 checksum update on `rotation.log`; structured log entry with ISO8601 timestamp regardless of success or failure.
- **Ansible playbooks** (`ansible/playbooks/`) — `rotate_passwords.yml`: AppRole auth + credential rotation with full playbook logging; `enforce_vault_baseline.yml`: Vault health and firewall baseline enforcement.
- **Session proxy** (`scripts/session_proxy.sh`) — intercepts SSH sessions via `script` utility; captures keystrokes and output streams to session index; enables complete forensic reconstruction of privileged session activity.
- **Audit reporter** (`scripts/audit_report.py`) — aggregates `vault-audit.log`, `rotation.log`, `ansible-rotation.log`, and `session-index.log` into a unified forensic report.
- **Hardening checker** (`scripts/harden_check.sh`) — validates 12 security controls: SELinux enforcing, Vault running, Vault unsealed, firewall rules, file permissions, TLS cert existence, AppRole enabled.
- **Flask dashboard** (`web/app.py`) — credential retrieval log, rotation history, session audit display; reads audit logs only; never exposes secret material.
- **Startup wrapper** (`scripts/start_pam_sim.sh`) — idempotent environment restore; unseals Vault from secured key file; validates Vault health before returning.

---

## Technology Stack

| Layer | Technology | Justification |
|---|---|---|
| Secret management | HashiCorp Vault 1.x — KV v2 | Versioned secret history; audit device; AppRole replaces the root token in scripts |
| Authentication | AppRole — wrapped `secret_id` | `role_id` plus `secret_id`; wrapped TTL prevents intercept-and-replay; `token_num_uses` limits blast radius |
| Automation | Ansible 2.x | Idempotent playbook execution; full execution log per rotation; readable audit trail for non-engineers |
| Scripting | Python 3.12 — `hvac`, `hashlib`, `subprocess` | Programmatic Vault interaction; SHA-256 integrity; subprocess for OS-level account management |
| Session auditing | Bash — `script` utility | Native RHEL keystroke capture; no agent installation required; output compatible with forensic review |
| TLS | OpenSSL — RSA-4096 CA, RSA-2048 server cert, SAN | Self-signed CA eliminates third-party dependency; SAN enforces hostname binding |
| Web dashboard | Flask | Lightweight audit surface; read-only Vault interaction; no secret material in UI layer |
| OS | RHEL 10.2 — SELinux enforcing, firewalld, systemd | SELinux enforcing and firewalld; `harden_check.sh` checks 12 settings |
| Credential encryption | Ansible Vault AES256 | `role_id` and `secret_id` encrypted at rest in `vars/vault_secrets.yml` (created from `vault_secrets.yml.example`, gitignored, never committed) |
| Log integrity | SHA-256 tamper-evident checksums | Rotation hash mismatch is a detectable tamper indicator; maps to NIST SI-7 |

> **Enterprise comparison:** CyberArk covers this ground with a vault (EPV), rotation (CPM), session recording (PSM) and analytics (PTA). I have a Vault, a rotation script, a text-stream session capture and a log reporter. Each is a small version of its counterpart, not an equivalent.

---

## Compliance & Security Controls

| Control | Implementation | File | Framework |
|---|---|---|---|
| Privileged credential vaulting | Vault KV v2 — versioned; no plaintext on disk | `vault-config/vault.hcl` | PCI DSS Req 8.3.1 |
| Machine identity — no root tokens | AppRole `role_id` + `secret_id`; root token excluded from all scripts | `ansible/vars/vault_secrets.yml` | PCI DSS Req 8.2 / NIST IA-9 |
| Automated credential rotation | Python + Ansible dual-path; 24-char random passwords | `scripts/rotate_password.py` · `ansible/playbooks/rotate_passwords.yml` | PCI DSS Req 8.3.9 / NIST IA-5 |
| Token TTL and use limits | `token_ttl=20m` · `token_max_ttl=30m` · `token_num_uses=10` | AppRole config | PCI DSS Req 8.2.8 / NIST IA-5 |
| Wrapped secret TTL | `secret_id` wrapped with 120-second TTL | AppRole config | NIST IA-5(1) |
| Least-privilege HCL policies | `cpm-rotation.hcl` scoped to single secret path only | `policies/cpm-rotation.hcl` | NIST AC-6 / PCI DSS Req 7.2 |
| Service account hardening | `svc-deploy` — `/sbin/nologin` shell; no interactive login | RHEL 10 OS config | PCI DSS Req 8.2 / NIST AC-2 |
| Transport encryption | TLS enforced on all Vault endpoints; HTTP disabled | `vault-config/vault.hcl` | PCI DSS Req 4.2.1 / NIST SC-8 |
| Privileged session capture | `session_proxy.sh` — keystroke and output stream logging | `scripts/session_proxy.sh` | PCI DSS Req 10.2.1 / NIST AU-14 |
| Audit log integrity | SHA-256 `rotation.hash`; Vault audit device | `scripts/rotate_password.py` | NIST SI-7 / PCI DSS Req 10.5 |
| Vault audit device | Every API request and response logged | `vault-config/vault.hcl` | PCI DSS Req 10.2 / NIST AU-2 |
| Audit log tamper detection | `rotation.hash` mismatch = tamper indicator | `scripts/rotate_password.py` | NIST AU-9 / PCI DSS Req 10.5 |
| SELinux enforcing | MAC layer above DAC; enforcing mode validated by `harden_check.sh` | RHEL 10 OS config | NIST AC-3(3) / CIS RHEL 10 |
| Credential encryption at rest | Ansible Vault AES256 on `vault_secrets.yml` | `ansible/vars/vault_secrets.yml` | NIST SC-28 / PCI DSS Req 3.5 |
| Hardening verification | `harden_check.sh` — 12-point automated control validation | `scripts/harden_check.sh` | CIS RHEL 10 / NIST CM-6 |

---

## Regulatory Framework Alignment

These mappings are my reading of each control, not an assessment against it.

| Framework | Control ID | Control Name | Implementation |
|---|---|---|---|
| **PCI DSS v4.0** | Req 7.2 | Access control system | `cpm-rotation.hcl` scoped to single secret path — least-privilege enforced at Vault policy layer |
| | Req 8.2 | User identification management | `svc-deploy` unique service account; AppRole machine identity replaces shared credentials for automation |
| | Req 8.3.1 | Credential storage | Vault KV v2 — no plaintext credentials on disk anywhere in the repository |
| | Req 8.3.9 | Credential rotation | Automated 24-character rotation via Python and Ansible; every attempt logged |
| | Req 10.2 | Audit log events | Vault audit device logs every API request and response with full event context |
| | Req 10.2.1 | Privileged session logging | `session_proxy.sh` captures complete SSH session including keystrokes and output |
| | Req 10.5 | Audit log protection | SHA-256 `rotation.hash` tamper detection; Vault audit device write-only |
| | Req 12.3.3 | Cryptographic key management | Ansible Vault AES256 for `role_id` + `secret_id`; TLS key excluded from source control |
| **NIST SP 800-53 r5** | AC-2 | Account Management | `svc-deploy` non-interactive shell; AppRole machine identity lifecycle managed via HCL |
| | AC-6 | Least Privilege | `cpm-rotation.hcl` grants write access to single KV path only |
| | AU-2 | Event Logging | Vault audit device + rotation log + Ansible log + session index — four independent log sources |
| | AU-9 | Protection of Audit Information | SHA-256 hash mismatch on `rotation.hash` is a tamper indicator |
| | AU-14 | Session Audit | `session_proxy.sh` — complete keystroke and output stream capture per privileged session |
| | IA-5 | Authenticator Management | 24-char random rotation; token TTL and use limits; wrapped `secret_id` |
| | IA-9 | Service Identification | AppRole provides unique machine identity per automation role |
| | SC-8 | Transmission Confidentiality | TLS enforced on all Vault endpoints; HTTP listener disabled |
| | SC-12 | Cryptographic Key Management | RSA-4096 CA key; RSA-2048 server key; both excluded from source control |
| | SC-28 | Protection of Information at Rest | Ansible Vault AES256 encrypts `role_id` + `secret_id` at rest |
| | SI-7 | Software and Information Integrity | SHA-256 `rotation.hash` proves rotation log integrity after every event |
| **SOC 2 (TSC)** | CC6.1 | Logical Access | AppRole replaces shared credentials for automation; scoped HCL policies apply least privilege |
| | CC6.2 | Authentication | Wrapped `secret_id` TTL + `token_num_uses` enforces time-bound machine authentication |
| | CC9.1 | Risk Mitigation | `harden_check.sh` 12-point verification provides ongoing control assurance |
| **ISO 27001:2022** | A.8.5 | Secure Authentication | AppRole + wrapped secret reduces static credential risk |
| | A.8.15 | Logging | Four independent audit log sources with tamper-evident integrity |
| | A.8.24 | Cryptography | AES256 for secrets at rest; RSA-4096/2048 for transport |

> **QSA Evidence Pointer:** Primary audit artifacts for this project:
> - `vault-audit.log` — every Vault API request and response; proves credential access is logged
> - `rotation.log` — every rotation attempt with ISO8601 timestamp and outcome
> - `rotation.hash` — SHA-256 proof of `rotation.log` integrity since last rotation
> - `ansible-rotation.log` — full Ansible playbook execution log per orchestrated rotation
> - `session-index.log` — session proxy capture index per privileged SSH session
> - `harden_check.sh` output — 12/12 PASS control verification record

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

## Known Limitations & Production Delta

| Limitation | Current State | Production Remediation |
|---|---|---|
| Static secrets | KV v2 — password rotation on schedule | Dynamic SSH Secrets Engine — ephemeral asymmetric key injection per session; eliminates static passwords entirely |
| Single-node Vault | File storage backend — single point of failure | Integrated Raft consensus cluster; 3-node minimum with explicit `retry_join` stanzas |
| Manual unseal | Key shares in `vault-init.txt` — requires human intervention on restart | AWS KMS or HSM auto-unseal; eliminates `vault-init.txt` dependency |
| Flask dashboard TLS | Self-signed cert on `:5000` — browser warning | Nginx reverse proxy with ECDHE-ECDSA-AES256-GCM-SHA384 cipher suite and HSTS headers |
| Ansible playbooks | Ad-hoc `uri` task pattern | Refactor to `community.hashicorp` collections; modular reusable roles |
| Session proxy | `script` utility — text stream capture | CyberArk PSM equivalent: protocol-aware recording with video replay and OCR search |
| SIEM integration | Host build: audit logs stay local. k3s build: Vault audit events ship hourly to the shared S3 data lake (from 2026-11-14) and are queryable in Athena. I loaded the June-July host-build log once. An hourly batch on the VM that runs Vault checks new events against eight alert rules and publishes hits to SNS. It is not real-time, nothing ships or alerts while the VM is off, and a late or missed rotation is not detected. Rotation, Ansible and session logs aren't shipped | A lake-side heartbeat for shipper silence (which would also catch a missed rotation); scheduled queries (Athena, Lambda, SNS); ship the other three log sources |
| Audit-log integrity | `rotation.hash` is stored beside `rotation.log` on the same host, so someone with write access to both can change both | Ship `rotation.log` and `rotation.hash` off-host to storage the rotation account can't modify |

---

## Kubernetes build: Waves 1 and 2, live in k3s

`k8s/` moves Vault onto Kubernetes: a StatefulSet on raft storage with AWS
KMS auto-unseal, the Kubernetes auth method the Vault Agent Injector needs,
Prometheus, Grafana and Pushgateway, and a `rotate-password` CronJob. It
runs in my k3s cluster, in the `pam-sim` namespace. I wrote Wave 1 on
2026-08-17 as a build pass and applied it before Wave 2 began on
2026-08-22. [`k8s/README.md`](k8s/README.md) carries a correction from
that date, and its remaining "not yet applied" wording is Wave 1-era.
Wave 2 ([`WAVE2_BUILD_LOG.md`](WAVE2_BUILD_LOG.md)) added a
cert-manager-issued injector certificate, tighter RBAC and default-deny
NetworkPolicies. The sections above, including the Known Limitations
table, describe the original host-based build.

Directly resolves two items from this table: **Single-node Vault** →
raft storage backend (`k8s/vault/01-configmap.yaml`, still one node this
wave — see that file's comment on what 3-node raft actually requires),
and **Manual unseal** → AWS KMS auto-unseal (seal stanza in the same
file; `vault-init.txt` is a host-based-only concept going forward for the
K8s target).

**Session proxy is explicitly NOT carried forward as-is.**
`session_proxy.sh`'s SSH+keystroke-capture approach has no pod analog;
the K8s replacement is API-server audit logging scoped to `kubectl exec`
events (who/what pod/when — request-and-response envelope, not a
keystroke replay). This is a real capability step down from the original
tool, disclosed as such in `k8s/README.md`, not something to read as
equivalent to the "Session proxy" row above.

---

## Audit-log shipping to the data lake (k3s build)

`audit-ship/ship_vault_audit.py` reads the Vault pod's audit log (`kubectl logs`, namespace `pam-sim`) and writes the audit events to the shared S3 bucket under `source=pam-sim/`, one file per UTC day. A systemd user timer runs it hourly on the VM. If the pod has restarted, it also reads the previous container log. A checkpoint file records the last event shipped, and each object's key is built from the first and last event times in it, so a rerun writes the same objects instead of duplicates. Before anything uploads, it scans the batch for values on a denylist and for 12-digit numbers; a hit stops the run with nothing written. The Athena table is `vault_audit_logs`, in the same database as the Okta logs, defined in [`aws/athena/vault_audit_logs.sql`](aws/athena/vault_audit_logs.sql). [`audit-ship/INSTALL.txt`](audit-ship/INSTALL.txt) has the setup steps.

**Alert rules**

In cluster mode, the same hourly run also checks the events that are new since the checkpoint against the rules below and publishes the hits to an SNS topic, one digest per rule (at most 10 entries each, then a count of the rest). Alerting and shipping run independently: an S3 failure doesn't block the alerts, an SNS failure doesn't block the upload, and hits that fail to publish are retried on the next run. Setup and a verification checklist are in `audit-ship/INSTALL.txt`.

| Rule | Severity | Fires on |
|---|---|---|
| denied-request | MEDIUM | A "permission denied" response, except on login paths |
| root-token-use | CRITICAL | The root policy on the token, or a `sys/generate-root` path |
| policy-change | HIGH | Write or delete on ACL policies, auth methods, mounts, auth roles or auth config (the message says applied, denied or unknown) |
| auth-failure | MEDIUM, HIGH at 5 or more in one run | A login response that carries an error |
| rotation-wrong-identity | HIGH | Write or delete on `svc-deploy`'s data or metadata path by a token without the rotation policy |
| rotation-extra-run | MEDIUM | A second rotation write to `svc-deploy`'s data path on the same local day (America/New_York); the first write of a day never alerts |
| audit-or-seal-change | CRITICAL | Write on `sys/audit/*`, `sys/seal` or `sys/step-down` |
| credential-read | MEDIUM | Read of `svc-deploy`'s data path by a token without the rotation policy (the `vault kv get` demo above triggers it) |

The rotation rule catches an extra rotation in a local day. It does not detect a late or missed rotation; a lake-side heartbeat is planned for that.

**What I checked**
- 114 unit tests in `audit-ship/tests/`: the 28 shipper tests plus tests for the alert rules, with a positive and a negative synthetic fixture for every rule.
- Replaying the live container log through the rules gave the expected hits. On 2026-11-19 I fired two of the rules on purpose against the k3s Vault: an unauthenticated read of a `sys/` path (denied-request) and a login with a role that does not exist (auth-failure). Each published one digest to SNS and the mail arrived. The other six rules are covered by synthetic fixtures only; I haven't seen them fire on live traffic.
- A second run right after the first shipped nothing new and wrote nothing.
- After loading, Athena's per-day event counts matched what the shipper reported: 139 events from a one-time load of the June-July host-build log, and 42 from the cluster between 2026-11-14 and 2026-11-18.

**What it doesn't do**
- Alerts are an hourly batch, not real-time. If the VM is off, nothing ships and nothing alerts, and a late or missed rotation is not detected. Planned: a lake-side heartbeat for shipper silence (which would also catch a missed rotation) and scheduled queries (Athena, Lambda, SNS).
- I haven't correlated these events with the Okta or CloudTrail data. That would be a time-window correlation, after a CloudTrail table exists.
- k3s events before 2026-11-14 aren't in the lake. Nothing shipped them, and container logs keep about 4 days.
- The VM runs on my laptop, so downtime leaves gaps once events age out of the container log.
- An event that arrives with a time earlier than the checkpoint is skipped.
- Only the Vault audit log is shipped, not rotation, Ansible or session logs.

---

## AI Security Forward-Link

pam-sim generates four independent audit log streams: Vault API events, rotation history, Ansible execution logs, and privileged session captures. The k3s build already ships the Vault events to the shared data lake, and [okta-aws-siem-stage2](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2) and [iam-auditor-ai](https://github.com/ReneeBuildsTech/iam-auditor-ai) are built and sit beside them. What isn't built is an **AI-assisted privileged access anomaly detection layer**, which would:
- Build a **baseline of expected rotation cadence and session patterns** per service account, flagging deviations as anomaly scores
- Correlate privileged credential access events with Okta auth failures and IAM escalation paths via Athena; no cross-source query is written yet
- Produce **labeled privileged session data** (normal rotation vs. emergency access vs. anomalous extraction attempt) as training input for a privileged access abuse classifier

*Platform trajectory: GRC Engineering → Cloud Security Engineering → AI Security Engineering*

---

## Quick Start

**Prerequisites:**
- RHEL 10 (or compatible) with Python 3.12, Ansible, OpenSSL
- HashiCorp Vault binary in PATH
- firewalld active
- Ansible Vault password file at `ansible/vault-pass/.vault_pass` (gitignored — not included in a fresh clone). Required before `ansible-playbook --syntax-check` or any playbook run will work, since the playbooks load `ansible/vars/vault_secrets.yml` (AES256-encrypted and gitignored; create it from `ansible/vars/vault_secrets.yml.example` first).

```bash
# 1. Generate TLS certificates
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

# 2. Generate vault.hcl from template (path is machine-specific, so the
#    real file is gitignored — see vault-config/vault.hcl.example)
sed "s|__PAM_SIM_HOME__|$HOME/pam-sim|g" \
  ~/pam-sim/vault-config/vault.hcl.example > ~/pam-sim/vault-config/vault.hcl

# 3. Start Vault
export VAULT_ADDR="https://127.0.0.1:8200"
export VAULT_CACERT="$HOME/pam-sim/vault-config/certs/ca.crt"
vault server -config=$HOME/pam-sim/vault-config/vault.hcl &
vault operator init -key-shares=5 -key-threshold=2

# Or, to restore an existing environment (does steps 2-3 above for you):
bash ~/pam-sim/scripts/start_pam_sim.sh

# 4. Verify hardening
bash ~/pam-sim/scripts/harden_check.sh

# 5. Run audit report
python3 ~/pam-sim/scripts/audit_report.py
```

---

## Repository Structure

```
pam-sim/
├── ansible/
│   ├── inventory/
│   │   └── hosts.ini                   # Target host definitions
│   ├── playbooks/
│   │   ├── rotate_passwords.yml        # AppRole auth + credential rotation
│   │   └── enforce_vault_baseline.yml  # Vault health + firewall enforcement
│   └── vars/
│       └── vault_secrets.yml.example   # placeholders — copy to vault_secrets.yml (gitignored)
├── policies/
│   ├── pam-admin.hcl                   # Read/write admin policy
│   ├── pam-readonly.hcl                # Read-only audit policy
│   └── cpm-rotation.hcl               # Scoped rotation-only policy
├── scripts/
│   ├── rotate_password.py              # Python rotation — AppRole + Vault write + SHA-256
│   ├── audit_report.py                 # Forensic report aggregator
│   ├── session_proxy.sh                # Privileged session capture proxy
│   ├── harden_check.sh                 # 12-point hardening verification
│   └── start_pam_sim.sh               # Environment startup and unseal wrapper
├── vault-config/
│   └── vault.hcl.example               # Vault listener config template — vault.hcl is generated at first run (gitignored, path is machine-specific)
├── k8s/                                 # Waves 1 and 2 — Vault on k3s with Agent Injector, Prometheus, Grafana and the rotation CronJob (live; see k8s/README.md)
├── aws/kms-vault-unseal/                # KMS key creation script for Vault auto-unseal; see k8s/README.md
├── aws/athena/                          # vault_audit_logs.sql — Athena table over the shipped Vault audit events
├── audit-ship/                          # ship_vault_audit.py, systemd service and timer, INSTALL.txt, tests (k3s build)
├── web/
│   ├── app.py                          # Flask audit dashboard
│   └── templates/
│       ├── dashboard.html              # Audit dashboard UI
│       └── login.html                  # Authentication page
├── COMPLIANCE.md                       # 44 controls — PCI DSS, SOX, NIST, ISO 27001, HIPAA
├── THREAT_MODEL.md                     # Expanded threat model — maps to PCI DSS Req 12.2
├── SECURITY.md                         # Scope, disclaimer, and vulnerability-reporting process
├── SECURITY_PLUS.md                    # CompTIA Security+ SY0-701 domain mapping
├── PLATFORM.md                         # ReneeBuilds platform architecture overview
├── SESSION_1_JOURNAL.md                # Build log — session 1
├── SESSION_2_JOURNAL.md                # Build log — session 2
├── CHANGELOG.md                        # Release history
├── LICENSE.md                          # MIT license
├── .env.example                        # Environment variable template
├── README.md                           # This file
└── .gitignore                          # Excludes vault-init.txt, vault-data/, vault.hcl, certs/, logs/
```

---

## Security Notes

- `vault-init.txt` (unseal keys + root token) excluded from source control via `.gitignore` — **never commit this file**
- `vault-data/` (Vault backend storage) excluded — contains live secret material
- `ansible/vault-pass/` excluded — contains Ansible Vault decryption key
- `vault-config/certs/*.key` excluded — contains TLS private keys
- `ansible/vars/vault_secrets.yml` is gitignored; the repository carries only `vault_secrets.yml.example`. Encrypt your own copy with `ansible-vault` and never commit it
- All automation authenticates via AppRole scoped tokens — no root token in any current script or playbook

---

## Related Projects

| Project | Repo | Relationship |
|---|---|---|
| keycloak-iam-lab | [ReneeBuildsTech/keycloak-iam-lab](https://github.com/ReneeBuildsTech/keycloak-iam-lab) | Upstream — keycloak-iam-lab establishes the identity and realm foundation; pam-sim adds privileged credential layer |
| okta-aws-siem-stage2 | [ReneeBuildsTech/okta-aws-siem-stage2](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2) | Shared data lake. Its S3 bucket and Athena database now also hold pam-sim's Vault audit events (`source=pam-sim/`, from 2026-11-14). Cross-source queries aren't written yet |
| grc-access-ai — Access Certification | [ReneeBuildsTech/grc-access-ai](https://github.com/ReneeBuildsTech/grc-access-ai) | Conceptual peer — grc-access-ai certifies identity access; pam-sim vaults and rotates privileged credentials |

- **Author:** [ReneeBuilds.com](https://reneebuilds.com)
- **License:** [MIT](LICENSE.md)
