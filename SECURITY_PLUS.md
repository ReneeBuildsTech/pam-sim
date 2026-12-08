# CompTIA Security+ SY0-701 — Domain Mapping
## PAM Simulation — HashiCorp Vault · AppRole · Ansible · TLS · SHA-256

This document maps every Security+ SY0-701 exam domain to its corresponding implementation in the PAM Simulation project. Each entry identifies the specific lab component, the technical mechanism, and the exam objective it satisfies.

---

## Domain 1.0 — General Security Concepts (12%)

| Objective | Lab Component | Implementation |
|---|---|---|
| 1.1 Security controls | `harden_check.sh` | 12-point hardening verification script validates technical, operational, and management controls in a single automated pass |
| 1.2 Fundamental security concepts — Least Privilege | `pam-readonly`, `cpm-rotation` HCL policies | API capabilities restricted to minimum required Vault paths; no wildcard access permitted |
| 1.2 Fundamental security concepts — Defense in Depth | Layered controls stack | Host-level (`nologin` shell) + network (`firewalld`) + cryptographic (TLS) + logical (Vault policies) controls layered across the environment |
| 1.2 Fundamental security concepts — Non-repudiation | `rotation.hash` + `vault-audit.log` | SHA-256 tamper-evident checksums combined with Vault audit device create irrefutable evidence of every privileged action |
| 1.4 Cryptographic concepts — Asymmetric encryption | TLS certificate infrastructure | RSA-4096 CA key, RSA-2048 server certificate; asymmetric key pair used for TLS handshake and session establishment |
| 1.4 Cryptographic concepts — Hashing | `rotation.hash` | SHA-256 hash of `rotation.log` generated after every rotation event; stored separately for integrity verification |
| 1.4 Cryptographic concepts — PKI | `vault-config/certs/` | Self-signed CA issues server certificate with Subject Alternative Names; full PKI chain from CA to leaf certificate |

---

## Domain 2.0 — Threats, Vulnerabilities, and Mitigations (22%)

| Objective | Lab Component | Implementation |
|---|---|---|
| 2.1 Threat actors — Insider threat | SoD enforcement | Separate `vault-admin` and `vault-auditor` accounts prevent any single identity from both performing and concealing privileged actions |
| 2.2 Vulnerability types — Credential exposure | AppRole authentication | Eliminates hardcoded root tokens and static passwords in source control; `vault_secrets.yml` encrypted with Ansible Vault AES256 |
| 2.2 Vulnerability types — Privilege escalation | Scoped Vault policies | `cpm-rotation` policy restricts access to rotation paths only; no lateral movement to other secret paths possible |
| 2.3 Indicators of compromise | `audit_report.py` | Aggregates rotation failures, access anomalies, and session events into unified forensic report; failed rotations preserved as audit evidence |
| 2.4 Mitigations — Patching and hardening | `harden_check.sh` | Validates SELinux enforcing, firewall rules, file permissions, service states, and TLS certificate validity in automated sequence |
| 2.4 Mitigations — Least privilege | Three-tier Vault policy model | Admin, read-only, and rotation policies enforce strict separation; no over-provisioned access paths |
| 2.5 Vulnerability scanning | `harden_check.sh` | Dynamic control verification scans live environment state — not static configuration — for real-time compliance evidence |

---

## Domain 3.0 — Security Architecture (18%)

| Objective | Lab Component | Implementation |
|---|---|---|
| 3.1 Security implications — On-premises | RHEL 10 + Vault deployment | Full on-premises PAM architecture; no cloud dependency; maps directly to enterprise data center deployments |
| 3.2 Secure network architecture — Segmentation | `firewalld` configuration | Port 8200 (Vault) and 5000 (Flask) explicitly opened; 5432 and other ports localhost-only; network segmentation enforced at host firewall |
| 3.2 Secure network architecture — Zero trust | AppRole machine identity | Every automated workflow authenticates independently; no persistent privileged sessions; trust never assumed, always verified |
| 3.3 Secure infrastructure — Identity and access management | Full Vault PAM stack | Credential vaulting, AppRole machine identity, policy-based access control, automated rotation, and session auditing implement complete IAM architecture |
| 3.3 Secure infrastructure — Certificate management | TLS PKI infrastructure | CA lifecycle, certificate signing, SAN configuration, private key permissions (chmod 600), and `.gitignore` exclusion documented and implemented |
| 3.4 Resilience — Redundancy | `start_pam_sim.sh` | Automated environment recovery script restores Vault, unseals, and starts Flask dashboard; idempotent execution handles already-running services |
| 3.4 Resilience — Backups | `vault-init.txt` (chmod 600) | Unseal keys stored securely with restricted permissions; unseal on restart is scripted in `scripts/start_pam_sim.sh` |

---

## Domain 4.0 — Security Operations (28%)

| Objective | Lab Component | Implementation |
|---|---|---|
| 4.1 Security techniques — Endpoint security | SELinux enforcing | SELinux enforcing mode validated by `harden_check.sh`; mandatory access control layer enforced at OS level |
| 4.1 Security techniques — Identity and access management | AppRole + Vault policies | Machine-to-machine authentication via AppRole; short-lived tokens (`token_ttl=20m`); automatic expiry enforced by Vault engine |
| 4.2 Vulnerability management | `harden_check.sh` 12-point verification | Continuous verification of security control operational status; maps to ongoing vulnerability management lifecycle |
| 4.3 Alerting and monitoring — Log aggregation | `audit_report.py` | Aggregates `rotation.log`, `vault-audit.log`, `access.log`, and `session-index.log` into unified audit report |
| 4.3 Alerting and monitoring — SIEM concepts | Multi-source log correlation | Separate log sources (Vault audit, Python rotation, Ansible rotation, session proxy) correlatable by timestamp for forensic reconstruction |
| 4.4 Incident response — Evidence preservation | SHA-256 tamper evidence | `rotation.hash` baseline checksum preserves log integrity; hash mismatch detects tampering before evidence is used in investigation |
| 4.4 Incident response — Forensics | `audit_report.py` | Structured forensic report correlates credential retrievals, rotation events, and session activity across all log sources |
| 4.5 Mitigation techniques — Access control | Vault policy enforcement | HCL policies enforced at API gateway; every request validated against policy before execution; deny-by-default model |
| 4.6 Digital forensics — Chain of custody | Tamper-evident audit trail | Vault audit device + rotation log + SHA-256 hash creates verifiable, tamper-evident chain of custody for all privileged actions |
| 4.6 Digital forensics — Non-repudiation | `session_proxy.sh` | `script` utility captures complete keystroke and output stream for privileged SSH sessions; irrefutable session evidence |

---

## Domain 5.0 — Program Management and Oversight (20%)

| Objective | Lab Component | Implementation |
|---|---|---|
| 5.1 Effective security governance — Policies | HCL policy files | `pam-admin.hcl`, `pam-readonly.hcl`, `cpm-rotation.hcl` implement technical enforcement of access control policies as code |
| 5.1 Effective security governance — Standards | Compliance framework mapping | 44 controls mapped across PCI DSS, SOX, NIST 800-53, ISO 27001, and HIPAA; every control tied to specific implementation evidence |
| 5.2 Risk management — Risk assessment | `harden_check.sh` findings | 12-point automated risk assessment produces pass/fail evidence per control; failed controls constitute documented risk findings |
| 5.3 Compliance — Privacy and sensitive data | Ansible Vault encryption | `vault_secrets.yml` encrypted AES256; private keys excluded from version control; no credentials in plaintext anywhere in repository |
| 5.3 Compliance — Data classifications | Vault secret path structure | `pam/data/linux/svc-deploy` path hierarchy enforces data classification and access segmentation by secret type |
| 5.4 Audits and assessments — Internal audits | `audit_report.py` | Self-contained audit reporting module produces structured evidence for internal control assessments |
| 5.4 Audits and assessments — Regulatory compliance | COMPLIANCE.md | 44 mapped controls with implementation evidence satisfy documentation requirements for PCI DSS, SOX, NIST, ISO 27001, and HIPAA audits |

---

## Domain Coverage Summary

| Domain | Weight | Coverage |
|---|---|---|
| 1.0 General Security Concepts | 12% | 7 objectives covered |
| 2.0 Threats, Vulnerabilities, and Mitigations | 22% | 7 objectives covered |
| 3.0 Security Architecture | 18% | 7 objectives covered |
| 4.0 Security Operations | 28% | 10 objectives covered |
| 5.0 Program Management and Oversight | 20% | 7 objectives covered |
| **Total** | **100%** | **38 objectives mapped** |

---

*All objectives mapped to working implementations on RHEL 10.2, HashiCorp Vault, Ansible, and Python 3.12. No simulated or theoretical controls — every entry corresponds to executable code or verifiable configuration in this repository.*
