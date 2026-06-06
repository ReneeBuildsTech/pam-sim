# Compliance Mapping — PAM Simulation
## HashiCorp Vault · AppRole · Ansible · TLS · SHA-256 Tamper Evidence

This document maps every technical control implemented in the PAM Simulation to its corresponding requirement across five compliance frameworks. Each control entry includes the framework, control identifier, requirement description, and the specific implementation evidence from this project.

---

## PCI DSS v4.0

| Control ID | Requirement | Implementation Evidence |
|---|---|---|
| Req 7.2.1 | Access to system components must be limited to only those individuals whose job requires such access | `pam-readonly` and `cpm-rotation` Vault HCL policies enforce least-privilege API path access; `vault-admin` and `vault-auditor` roles enforce SoD at the directory level |
| Req 7.2.2 | Access is assigned to users based on job classification and function | Separate Vault policies per role: `pam-admin` (read/write), `pam-readonly` (read only), `cpm-rotation` (rotation paths only) |
| Req 8.2.1 | All user IDs and authentication credentials are managed and controlled | `svc-deploy` service account managed via Vault KV engine; no shared credentials; machine identity via AppRole |
| Req 8.3.6 | Passwords must meet minimum complexity requirements | `generate_password()` in `rotate_password.py` produces 24-character random passwords with mixed character sets |
| Req 8.6.1 | System/application accounts are managed via policies | AppRole `pam-rotation` role configured with `token_ttl=20m`, `token_max_ttl=30m`, `token_num_uses=10`; short-lived credentials enforced by policy |
| Req 10.2.1 | Audit logs capture all access to system components | `vault-audit.log` captures every API call to Vault; `rotation.log` records every credential rotation event with timestamp |
| Req 10.2.4 | Invalid logical access attempts are logged | Failed Vault authentication attempts recorded in audit log with requestor IP and timestamp |
| Req 10.3.2 | Audit logs are protected from destruction and unauthorized modifications | `rotation.hash` SHA-256 checksum generated after every rotation event; hash mismatch indicates log tampering |
| Req 10.5.1 | Retain audit log history for at least 12 months | Log retention policy documented; `rotation.log` and `vault-audit.log` preserved with tamper-evidence checksums |
| Req 12.3.3 | All cryptographic keys and certificates are documented and in use | RSA-4096 CA key, RSA-2048 server certificate with SAN; `vault.crt` and `ca.crt` documented in `vault-config/certs/` |

---

## SOX ITGC (IT General Controls)

| Control ID | Requirement | Implementation Evidence |
|---|---|---|
| CC6.1 | Logical access security measures restrict access | Vault HCL policies restrict API capabilities to minimum required paths; AppRole eliminates shared root token usage |
| CC6.2 | Prior to issuing system credentials, authorization is confirmed | AppRole `secret_id` wrapped with 120-second TTL; unwrap must occur immediately — expired tokens regenerated, not reused |
| CC6.3 | Access is removed when no longer required | AppRole `token_num_uses=10` enforces automatic credential expiry; `token_ttl=20m` enforces session termination |
| CC7.2 | The entity monitors system components for anomalies | `audit_report.py` aggregates rotation events, access logs, and SSH sessions into unified forensic report |
| CC9.1 | The entity identifies and assesses risks | `harden_check.sh` performs 12-point hardening verification; all controls documented with pass/fail evidence |
| Section 404 | Management assessment of internal controls over financial reporting | Automated credential rotation for financial system service accounts; complete audit trail from rotation trigger to Vault write confirmation |

---

## NIST SP 800-53 Rev 5

| Control ID | Requirement | Implementation Evidence |
|---|---|---|
| AC-2 | Account Management | Service account `svc-deploy` provisioned with `/sbin/nologin` shell; Vault manages all credential lifecycle events |
| AC-6 | Least Privilege | Three scoped Vault policies enforce minimum necessary capabilities; no wildcard path access permitted |
| AC-17 | Remote Access | All Vault API communication over TLS 1.2+; `VAULT_ADDR` set to `https://`; plaintext HTTP disabled |
| IA-2 | Identification and Authentication | AppRole machine identity replaces static root token; role_id + secret_id two-factor machine authentication |
| IA-5 | Authenticator Management | 24-character password complexity enforced programmatically; automated rotation via Ansible and Python; no manual password setting |
| IA-9 | Service Identification and Authentication | AppRole `pam-rotation` role provides cryptographic machine identity for all automated rotation workflows |
| AU-2 | Event Logging | Vault audit device logs all requests and responses; `rotation.log` captures Python and Ansible rotation events separately |
| AU-9 | Protection of Audit Information | SHA-256 tamper-evident checksums (`rotation.hash`) generated after every rotation event; hash stored separately from log |
| AU-14 | Session Audit | `session_proxy.sh` intercepts privileged SSH sessions via `script` utility; keystrokes and output streams captured to session index |
| SC-8 | Transmission Confidentiality and Integrity | TLS enforced on all Vault listener connections; self-signed CA with RSA-4096; server certificate with Subject Alternative Names |
| SC-12 | Cryptographic Key Establishment and Management | CA key (RSA-4096), server key (RSA-2048) generated locally; private keys chmod 600; excluded from version control via `.gitignore` |
| SC-28 | Protection of Information at Rest | `ansible/vars/vault_secrets.yml` encrypted with Ansible Vault AES256; plaintext credentials never written to disk |
| SI-2 | Flaw Remediation | Hardening check script validates all security controls are operational after every environment restart |
| SI-7 | Software, Firmware, and Information Integrity | `rotation.hash` SHA-256 baseline checksum detects unauthorized modification of rotation audit logs |

---

## ISO 27001:2022

| Control | Requirement | Implementation Evidence |
|---|---|---|
| A.5.15 | Access control | Vault HCL policies enforce role-based access control across all secret paths; no shared credentials |
| A.5.16 | Identity management | AppRole machine identity lifecycle managed programmatically; `role_id` and `secret_id` rotation documented |
| A.5.17 | Authentication information | Wrapped `secret_id` with 120-second TTL; `token_num_uses` limits credential reuse; automated rotation eliminates static passwords |
| A.8.2 | Privileged access rights | Separate `vault-admin` and `vault-auditor` accounts enforce SoD; `pam-readonly` policy prevents auditor from modifying secrets |
| A.8.5 | Secure authentication | TLS mutual authentication enforced; AppRole two-factor machine authentication; no anonymous Vault access permitted |
| A.8.15 | Logging | Vault audit device, Python rotation log, Ansible rotation log, and session proxy capture complete privileged access audit trail |
| A.8.16 | Monitoring activities | `audit_report.py` aggregates all log sources into unified forensic report; SHA-256 integrity verification on rotation logs |
| A.8.24 | Use of cryptography | RSA-4096 CA, RSA-2048 server certificate, AES-256 Ansible Vault encryption, SHA-256 log integrity checksums |

---

## HIPAA Security Rule

| Control | Requirement | Implementation Evidence |
|---|---|---|
| § 164.308(a)(1) | Security management process | `harden_check.sh` provides automated 12-point security control verification; all findings documented with pass/fail status |
| § 164.308(a)(3) | Workforce access management | Vault policies enforce need-to-know access; AppRole eliminates shared administrative credentials in automated workflows |
| § 164.308(a)(5) | Security awareness and training | Session proxy captures privileged session activity; audit trail supports workforce accountability requirements |
| § 164.312(a)(1) | Access control | Unique machine identity per automated workflow via AppRole; `svc-deploy` account isolated with `nologin` shell |
| § 164.312(b) | Audit controls | Complete audit trail: Vault audit device + Python rotation log + Ansible rotation log + session proxy + tamper-evident hash |
| § 164.312(e)(1) | Transmission security | TLS enforced on all Vault API communication; plaintext HTTP disabled at listener configuration level |

---

## Control Summary

| Framework | Controls Mapped |
|---|---|
| PCI DSS v4.0 | 10 |
| SOX ITGC | 6 |
| NIST SP 800-53 r5 | 14 |
| ISO 27001:2022 | 8 |
| HIPAA Security Rule | 6 |
| **Total** | **44** |

---

*All controls implemented and verified on RHEL 10.2, HashiCorp Vault 1.x, Ansible 2.x. Hardening verification: 12/12 controls passing (`harden_check.sh`).*
