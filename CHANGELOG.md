# Changelog

All notable changes to this project are documented in this file.
This project follows [Semantic Versioning](https://semver.org/).

<!-- Types of changes: Added · Changed · Deprecated · Removed · Fixed · Security -->

---

## [Unreleased]

### Security
- `ansible/vars/vault_secrets.yml` untracked and gitignored; `vault_secrets.yml.example` documents the expected `vault_role_id` and `vault_secret_id` variables. The committed file held a single `vault_root_token` value that no playbook referenced, so the playbooks could not have run from it as documented
- Vault root token revoked and confirmed dead via `token lookup` (403) — prior local build had not fully removed root-token dependency from automation despite `1.0.0` documentation stating AppRole was in place
- `scripts/rotate_password.py` — completed AppRole login flow refactor (`role_id`/`secret_id`) that had not actually been committed; static root-token reference removed
- `web/app.py` — removed dead `ROOT_TOKEN` reference; hardcoded Flask `secret_key` replaced with `os.getenv("FLASK_SECRET_KEY")`
- `.env.example` added with placeholder values for portfolio readability
- Git history scrubbed via `git filter-repo --replace-text` — old Vault root token, old Flask secret key, old AppRole `secret_id`/`role_id`; verified clean via independent fresh clone
- Discovered and securely deleted an untracked `backups/env.bak` file holding live rotated credentials in plaintext, outside `.gitignore` coverage — never committed, removed via `shred -u`
- `.gitignore` hardened with `backups/` and `*.bak` patterns

### Fixed
- Vault TLS validation failure — root-caused to a duplicate listener block in `/etc/vault.d/vault.hcl` (corrected block + a stale stock block both present), causing intermittent serving of the wrong cert; resolved by removing the stale block
- Vault CLI-vs-app trust gap — `VAULT_CACERT` does not propagate to `hvac`; `verify=` now set explicitly via env var in `rotate_password.py`
- `web/app.py` — `VAULT_ADDR` was hardcoded to `http://127.0.0.1:8200` (never actually worked against this repo's TLS-only Vault listener) and `app.run()` had no `ssl_context` despite README/CHANGELOG claiming HTTPS on `:5000`; now reads `VAULT_ADDR`/`VAULT_CACERT` from env and actually serves TLS
- `ansible/playbooks/enforce_vault_baseline.yml` — `svc-deploy` was provisioned with `shell: /bin/bash`, contradicting the `/sbin/nologin` posture README.md and COMPLIANCE.md had always documented; corrected now that session capture no longer depends on an SSH-able shell (see Wave 1 below)

### Added — Wave 1: K8s + Vault (Agent Injector) + Prometheus + Grafana (build pass only)
- `k8s/vault/` — Vault StatefulSet on raft integrated storage (single node this wave) with a PVC, replacing the single-node `file` storage backend for the K8s target; pinned to `hashicorp/vault:2.0.4` (current stable verified live against Docker Hub's registry, 2026-08-17 — a major version jump from the 1.x line this repo's other docs were written against, flagged in `k8s/README.md`)
- `k8s/vault/01-configmap.yaml` — AWS KMS auto-unseal (`seal "awskms"`), eliminating the `vault-init.txt` manual-unseal dependency for the K8s target
- `k8s/vault-provision/` — codifies what were previously one-off, uncommitted `vault write`/`vault audit enable`/`vault policy write` commands (recorded only in SESSION_2_JOURNAL.md) as real, idempotent scripts: AppRole role provisioning, audit device enablement, KV engine mount, policy loading, and Kubernetes auth method setup
- `k8s/vault-injector/` — Vault Agent Injector (`hashicorp/vault-k8s:1.7.6`) manifests, required for the Injector pattern to function at all per the Kubernetes auth method it depends on
- `k8s/rotation-cronjob/` — containerized `rotate_password.py` for K8s; `PAM_SIM_TARGET=k8s` skips the OS-level `sudo chpasswd` call (no pod equivalent), Vault-side rotation logic unchanged; pushes `pam_sim_rotation_total` to a Pushgateway for the Grafana panel
- `k8s/audit/audit-policy.yaml` — Kubernetes API server audit policy capturing `kubectl exec`/`attach`/`portforward` events, as the explicit, disclosed-as-lighter-capability replacement for `session_proxy.sh` in the K8s target (session_proxy.sh's SSH+keystroke approach does not translate to pods and was not adapted)
- `k8s/prometheus/`, `k8s/grafana/` — Vault telemetry scrape (`unauthenticated_metrics_access`), Pushgateway for the CronJob's metrics, and a dashboard (seal status, secret access rate, rotation success/failure, and an explicit "not yet wired" panel for AppRole login failures rather than a misleading approximation)
- `aws/kms-vault-unseal/create-kms-key.sh` — KMS key creation for the auto-unseal stanza; **not run this pass** — real billed AWS infrastructure, left for deliberate execution rather than an unattended chain
- See `k8s/README.md` for the full build log, what's verified vs. best-effort, and open decisions before a walkthrough

---

## [1.0.0] — 2026-06-14

### Added
- HashiCorp Vault 1.x deployment — TLS listener on `:8200`; file storage backend; audit device writing to `vault-audit.log`; configured via `vault-config/vault.hcl`
- KV v2 secrets engine — `svc-deploy` Linux service account credentials stored with full version history; no plaintext credentials on disk
- AppRole authentication (`policies/`) — `role_id` + `secret_id` two-factor machine identity; eliminates hardcoded root tokens from all automation; wrapped `secret_id` with 120-second TTL; `token_ttl=20m`, `token_max_ttl=30m`, `token_num_uses=10`
- HCL policies — `pam-admin.hcl` (read/write); `pam-readonly.hcl` (read-only audit); `cpm-rotation.hcl` (scoped to `svc-deploy/password` path only)
- Python rotator (`scripts/rotate_password.py`) — AppRole authentication; 24-character random password generation via `secrets` module; Vault KV v2 write; SHA-256 checksum of `rotation.log` stored to `rotation.hash` after every event; structured log entry with ISO8601 timestamp regardless of success or failure
- Ansible rotation playbook (`ansible/playbooks/rotate_passwords.yml`) — AppRole auth + credential rotation with full Ansible playbook logging; idempotent execution
- Ansible baseline playbook (`ansible/playbooks/enforce_vault_baseline.yml`) — Vault health check and firewall baseline enforcement
- Ansible Vault encryption (`ansible/vars/vault_secrets.yml`) — `role_id` and `secret_id` encrypted AES256 at rest; never plaintext in repository
- Privileged session proxy (`scripts/session_proxy.sh`) — intercepts SSH sessions via `script` utility; captures keystrokes and output streams to session index; enables complete forensic reconstruction of privileged session activity
- Audit report aggregator (`scripts/audit_report.py`) — aggregates `vault-audit.log`, `rotation.log`, `ansible-rotation.log`, and `session-index.log` into unified forensic report
- Hardening checker (`scripts/harden_check.sh`) — validates 12 security controls in single automated pass: SELinux enforcing, Vault running, Vault unsealed, firewall rules, file permissions, TLS cert, AppRole enabled; result: 12/12 PASS
- Environment startup wrapper (`scripts/start_pam_sim.sh`) — idempotent environment restore; unseals Vault from secured key file; validates Vault health before returning
- TLS certificates — RSA-4096 self-signed CA (`ca.key`, `ca.crt`); RSA-2048 server cert (`vault.key`, `vault.crt`) with SAN (`DNS:localhost`, `IP:127.0.0.1`); `chmod 600` on private keys
- Flask audit dashboard (`web/app.py`) — credential retrieval log, rotation history, session audit display; reads audit logs only; never exposes secret material to UI layer; HTTPS on `:5000`
- `svc-deploy` Linux service account — `/sbin/nologin` shell; no interactive login; managed via `useradd`
- `SESSION_1_JOURNAL.md` and `SESSION_2_JOURNAL.md` — complete build logs with dependency resolution, issue troubleshooting, and milestone timestamps
- `COMPLIANCE.md` — 44 controls mapped across PCI DSS v4.0 (10), SOX ITGC (6), NIST SP 800-53 r5 (14), ISO 27001:2022 (8), HIPAA Security Rule (6)
- `SECURITY_PLUS.md` — CompTIA Security+ SY0-701 domain mapping
- `PLATFORM.md` — ReneeBuilds platform architecture overview
- `.env.example`, `README.md`, `CHANGELOG.md`, `LICENSE.md`, `SECURITY.md`

### Fixed
- Vault `start` vs `server` command — initial deployment used incorrect subcommand; replaced with `vault server -config=vault.hcl`
- Vault unseal after restart — file storage backend does not auto-unseal; `start_pam_sim.sh` handles unseal from secured key file on environment restore
- AppRole `secret_id` wrapped TTL — initial configuration used `token_period` instead of `secret_id_ttl`; corrected to enforce 120-second unwrap window
- `ansible-vault` decryption in playbook — `vault_password_file` path must be absolute; relative path caused decryption failure when playbook invoked from non-project directory
- Flask TLS on `:5000` — initial deployment served HTTP; replaced with `ssl_context` using self-signed cert; firewall rule added for port 5000
- `script` session proxy output path — initial implementation wrote to `/tmp`; path changed to project `logs/` directory with per-session filename including ISO8601 timestamp
- `rotation.hash` not updating — initial SHA-256 implementation read `rotation.log` before write completed; fixed by flushing file handle before computing checksum
- Vault audit device path — relative path in `vault.hcl` caused audit log to land in wrong directory when Vault started from non-project root; replaced with absolute path via `os.path.expanduser`
- SELinux denial on Vault data directory — `vault-data/` created with default context; SELinux blocked file storage writes; resolved via `chcon -R -t svirt_sandbox_file_t vault-data/`

### Security
- `vault-init.txt` (unseal keys + root token) excluded from source control via `.gitignore` — never commit this file
- `vault-data/` (Vault backend storage) excluded — contains live secret material
- `ansible/vault-pass/` excluded — contains Ansible Vault decryption key
- `vault-config/certs/*.key` excluded — TLS private keys never in repository
- `ansible/vars/vault_secrets.yml` committed encrypted (AES256) — never edit without `ansible-vault edit`
- All automation authenticates via AppRole scoped tokens — no root token in any current script or playbook
- Vault audit device enabled from initial deployment — every API request and response logged before any credential access
- SELinux enforcing confirmed — `harden_check.sh` validates `getenforce` returns `Enforcing` as first check
