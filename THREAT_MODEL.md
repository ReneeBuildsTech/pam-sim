# Threat Model — PAM Simulation

This document is the expanded threat model referenced from the README's "Threat Model" summary and "Simulated Environment Scope" section. It exists to satisfy PCI DSS v4.0 **Req 12.3.1** ("a targeted risk analysis is performed for each PCI DSS requirement that the entity meets with the customized approach") and **Req 12.5.2** (CDE scope and boundary definition) with a documented, repeatable analysis rather than an informal description — the README section is the summary; this is the underlying analysis.

---

## 1. Scope and assets

**In scope:**

| Asset | Description | Sensitivity |
|---|---|---|
| `svc-deploy` credential | Linux service-account password stored in Vault KV v2 | High — direct system access if recovered |
| Vault unseal keys | 5 Shamir key shares, threshold 2, written to `vault-init.txt` at `vault operator init` | Critical — full Vault compromise if 2+ recovered |
| AppRole `role_id` / `secret_id` | Machine identity credentials used by Ansible/Python rotation clients | High — grants the rotation client's Vault capabilities |
| `rotation.log` / `vault-audit.log` | Audit trail of every rotation attempt and every Vault API call | Medium — integrity matters more than confidentiality |
| `rotation.hash` | SHA-256 tamper-evidence checksum over `rotation.log` | Medium — its own integrity underwrites the log's |
| Session capture logs (`logs/sessions/*.log`) | `script`-captured SSH keystream from privileged sessions | High — may contain typed secrets, command history |
| TLS private keys (`vault.key`, `ca.key`) | RSA-4096/2048 keys for the Vault listener | High — enables MITM/impersonation of the Vault endpoint |
| Flask session cookie / `FLASK_SECRET_KEY` | Signs the dashboard's session cookie | Medium — cookie forgery if the key leaks |

**Out of scope** (see README's Known Limitations table for the production remediation path for each):
- Network-layer intrusion detection upstream of the RHEL 10 host
- Lateral movement beyond the RHEL 10 host once an attacker has a foothold
- Vault HA/failover — this is a deliberately single-node lab deployment
- Physical/hypervisor-layer attacks against the VM itself

---

## 2. Actors

| Actor | Capability |
|---|---|
| **External attacker** | No initial access; must first compromise the RHEL 10 host or intercept network traffic to `127.0.0.1:8200` (i.e., must already be on-host — see Trust Boundaries below) |
| **Malicious/compromised local process** | Runs as an unprivileged user on the same host as Vault; can read any file its user can read, but not root-owned files without further privilege escalation |
| **Insider with `svc-deploy` credentials** | Has legitimate access to one rotated credential; motive would be to retain access past rotation or pivot to Vault itself |
| **Insider with Vault policy access** | Holds `pam-admin`, `pam-readonly`, or `cpm-rotation` capabilities; scope of harm is bounded by the policy's HCL (see §4) |
| **Auditor/reviewer** | Reads `rotation.log`, `vault-audit.log`, session captures; should not be able to write or tamper without detection |

---

## 3. Trust boundaries

```
┌─────────────────────────── RHEL 10 host ───────────────────────────┐
│                                                                      │
│   ┌────────────┐   TLS 1.2+    ┌──────────────┐                     │
│   │  Ansible / │──────────────▶│  Vault server │◀──── vault CLI     │
│   │  Python    │  AppRole auth │  127.0.0.1:   │      (operator)    │
│   │  rotation  │               │  8200         │                    │
│   │  clients   │               └──────┬───────┘                     │
│   └────────────┘                      │ file storage                │
│                                        ▼                             │
│                                 vault-data/ (root-owned dir)         │
│                                                                       │
│   ┌────────────┐   HTTP        ┌──────────────┐                     │
│   │  Browser   │──────────────▶│  Flask :5000 │── reads rotation.log│
│   │  (analyst) │  session cookie│  dashboard   │   (no Vault access) │
│   └────────────┘               └──────────────┘                     │
│                                                                       │
│   session_proxy.sh ── script(1) ──▶ logs/sessions/*.log              │
└──────────────────────────────────────────────────────────────────────┘
```

The **outermost trust boundary is the RHEL 10 host itself** — Vault's listener is bound to `127.0.0.1:8200` only, so no network-based attacker reaches it without first gaining host access (matches README's "Network boundary" row). The **inner boundary is root vs. unprivileged local user**: `vault-data/`, `vault-init.txt`, and `.vault_pass` are all `chmod 600`/root-adjacent, so an unprivileged local process cannot read Vault's storage or unseal material directly — it would need privilege escalation first. The **Flask dashboard is a separate, lower-trust boundary**: it never holds a Vault token or the unseal material, it only reads already-written log files, so compromising the dashboard does not, by itself, grant Vault access.

---

## 4. STRIDE analysis

| Component | Spoofing | Tampering | Repudiation | Info Disclosure | DoS | Elevation of Privilege |
|---|---|---|---|---|---|---|
| **Vault server** | Self-signed CA could be spoofed if `VAULT_CACERT` isn't pinned by the client — mitigated: every client (`rotate_password.py`, both playbooks, `web/app.py` via `.env`) explicitly sets `ca_path`/`VAULT_CACERT` | Storage backend is file-based on local disk; an attacker with root could edit `vault-data/` directly, bypassing Vault's own integrity checks — **residual risk**, not mitigated by this project (see Known Limitations: "Single-node Vault") | Vault's own audit device logs every API call with the calling identity — satisfies AU-2/AU-9 | Unsealed Vault in memory holds the master key; a root-level memory dump would recover it — **residual risk**, mitigated in production by HSM/KMS auto-unseal | Single Vault process, single-node storage — one crashed process halts all PAM operations; no HA (documented, deliberate lab simplification) | N/A — Vault itself is the highest-privilege component in this trust boundary |
| **AppRole auth (`role_id`/`secret_id`)** | `secret_id` is wrapped with a 120-second TTL specifically to prevent an intercepted-and-replayed unwrap request from succeeding after the window closes | `vars/vault_secrets.yml` (containing `role_id`/`secret_id`) is AES-256 encrypted via Ansible Vault — an attacker without `.vault_pass` cannot read or modify it undetected | Every AppRole login is itself a Vault audit-logged event | `role_id` alone is not sensitive (it's a public identifier by Vault's own design); `secret_id` is the sensitive half, and it's the thing that's wrapped+encrypted | `token_num_uses=10` means a leaked, already-exhausted token self-expires — bounds the DoS/abuse window of a leaked token | AppRole policy (`pam-rotation`) is scoped to rotation paths only — cannot be used to read arbitrary secrets or modify Vault policy |
| **Rotation clients (`rotate_password.py`, Ansible)** | N/A — these are the authenticating parties, not something else spoofs *as* them within this boundary | Both clients log every attempt to `rotation.log` **regardless of outcome** — a tampering/failure event is itself recorded, not silently dropped | `rotation.log` entries include timestamp + actor (`[PYTHON]`/`[ANSIBLE][APPROLE]`) + outcome | New password is generated with `secrets`/Ansible's `password` lookup (CSPRNG-backed), never logged in plaintext to `rotation.log` — only success/failure and metadata are logged | A rotation client crash mid-run leaves the old password valid (fails safe — no partial/locked-out state) | Rotation clients run with exactly the Vault capabilities `cpm-rotation.hcl` grants — cannot read `pam-admin`-only paths even if the script were compromised |
| **Audit trail (`rotation.log` + `rotation.hash`)** | N/A | SHA-256 checksum of `rotation.log`, stored **separately** in `rotation.hash` — an attacker who edits `rotation.log` without also correctly regenerating `rotation.hash` is detectable; an attacker who can modify *both* files defeats this (root-level compromise — same residual risk as Vault storage tampering above) | This mechanism exists specifically to make repudiation ("I didn't do that rotation") harder to sustain against a clean checksum trail | Log contains metadata (timestamps, actor, outcome, hostname) but not the password itself | N/A | N/A |
| **Session proxy (`session_proxy.sh`)** | N/A | Captured session logs are appended, not designed to be edited in place — an attacker with local write access could still truncate/edit a session log file; no cryptographic sealing on session logs today (**gap** — see §5) | Session index (`session-index.log`) provides a queryable record of who ran what session and when | Session captures may contain any secret typed during the session (passwords, tokens pasted into a shell) — this is inherent to keystroke capture and should inform what operators do inside a captured session | N/A | N/A |
| **Flask dashboard** | Session cookie is signed with `FLASK_SECRET_KEY` (env-sourced, not hardcoded — see CHANGELOG) — an attacker without the key cannot forge a valid session cookie | Dashboard is read-only against log files; it has no Vault write path, so it cannot itself be used to tamper with Vault state | N/A — dashboard doesn't perform actions worth repudiating | Dashboard is served over HTTP with a self-signed-adjacent setup on `:5000` (see Known Limitations: "Flask dashboard TLS") — **credentials to the dashboard itself, and the cookie, cross the wire in the clear today**; production remediation is the documented Nginx/TLS reverse proxy | N/A | Dashboard process runs as the same user as everything else in this lab; no separate privilege boundary from the rest of the app today |

---

## 5. Attack scenario walkthroughs

**Scenario A — Attacker intercepts a `secret_id` in transit.**
Even with the value in hand, the 120-second wrap TTL means the attacker must unwrap it before the legitimate rotation client does, and before the window closes. If the legitimate client already unwrapped it, the attacker's unwrap attempt fails (Vault wrapped tokens are single-use). **Mitigated** by the existing wrap-TTL design; no further action needed for this lab's threat level.

**Scenario B — Attacker recovers `rotation.log` but not `rotation.hash` (or vice versa).**
A modified `rotation.log` without a matching `rotation.hash` is immediately detectable by re-hashing and comparing. This only fails if the attacker can modify both files with the same access level — which, given both live under the same home directory, means this control's real strength is against *accidental* corruption and *non-root* tampering, not a fully root-compromised host. **Documented as a residual risk**, not a false sense of security.

**Scenario C — Attacker gains the `svc-deploy` password itself.**
Because the account has `/sbin/nologin` shell (per COMPLIANCE.md AC-2 evidence), a bare password recovery doesn't grant interactive shell access by itself — it's only useful for whatever the service account is used for programmatically. Rotation on the documented cadence bounds how long a leaked password stays valid.

**Scenario D — Attacker with local unprivileged access tries to read Vault's unseal keys.**
`vault-init.txt` is `chmod 600` (verified by `harden_check.sh`), owned by the user that ran `vault operator init`. An unprivileged attacker on the same host cannot read it without privilege escalation. **Same for `.vault_pass`** (Ansible Vault decryption key) — also `chmod 600`, also checked by `harden_check.sh`.

---

## 6. Residual risks / known gaps

These are carried forward from the STRIDE table above and cross-referenced to README's "Known Limitations & Production Delta" table where a production remediation is already documented:

1. **Root-level host compromise defeats file-based Vault storage integrity and the SHA-256 log-tamper check simultaneously.** No mitigation attempted in this lab; production path is Raft + HSM/KMS auto-unseal (README).
2. **Session capture logs have no cryptographic sealing** — unlike `rotation.log`, there's no `session.hash` equivalent today. This is a genuine gap uncovered by writing this document, not previously tracked. Recommended follow-up: extend the same SHA-256-checksum-on-write pattern already used for `rotation.log` to `logs/sessions/*.log`.
3. **Flask dashboard is HTTP/self-signed on `:5000`**, not yet behind the documented Nginx+TLS reverse proxy (README Known Limitations).
4. **No SIEM integration** — all detection here is log-review-after-the-fact, not real-time alerting (README Known Limitations, AI Security Forward-Link).

---

## 7. Review cadence

This threat model should be re-reviewed whenever: a new Vault auth method or secrets engine is added, the trust boundary changes (e.g., Vault's listener is ever exposed beyond `127.0.0.1`), or a new component reads/writes the audit trail. No fixed calendar cadence is enforced in this lab; production deployments should tie this to the standard annual PCI DSS risk-analysis cycle referenced in Req 12.3.1.
