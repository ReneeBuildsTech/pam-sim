# ReneeBuilds Identity & Compliance Platform

**A full-lifecycle identity security and compliance engineering portfolio targeting financial services, healthcare, and federal contracting environments.**

---

## What This Platform Is

Most security portfolios are a collection of isolated labs. This one is different.

The ReneeBuilds Identity & Compliance Platform is ten projects engineered to work as a single, continuous system — from provisioning an identity on day one to auditing its policy posture years later. Each project solves a distinct layer of the identity security problem. Together they answer the question that matters in regulated industries:

> *"Can you build, secure, and govern an identity infrastructure that would survive a PCI DSS assessment, a SOX audit, or a FedRAMP review?"*

The answer is documented here, in working code, mapped to compliance controls, and deployable from scratch.

---

## The Problem This Platform Solves

In financial services, healthcare, and federal environments, identity is the primary attack surface. Regulators — PCI DSS, HIPAA, SOX, NIST 800-53, FedRAMP — all converge on the same requirement: you must be able to prove who has access, what they're allowed to do, and that you're continuously watching.

Most organizations have point solutions, a Keycloak instance here, PAM tool there, a compliance spreadsheet somewhere. What they rarely have is a connected system where every layer produces evidence that feeds the next.

ReneeBuilds Identity & Compliance Platform builds that connected system from the ground up.

---

## Platform Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│              IDENTITY PROVISIONING LAYER                        │
│                                                                 │
│  keycloak-iam-lab               pam-sim                        │
│  (Who gets access and how?)     (How are privileged             │
│  OIDC · SAML · JML automation   credentials protected?)         │
│  PostgreSQL audit pipeline      HashiCorp Vault · AppRole       │
│  52 compliance controls         Ansible automation · TLS        │
└────────────────────────┬────────────────────┬───────────────────┘
                         │                    │
                         ▼                    ▼
┌─────────────────────────────────────────────────────────────────┐
│                   SHARED AUDIT DATA LAKE                        │
│                                                                 │
│           AWS S3  ·  Amazon Athena  ·  AWS SNS                  │
│                                                                 │
│   source=mcig_governance/   source=pam-sim/                     │
│   source=iam-auditor/       source=okta/                        │
│   source=cloudtrail/        source=compliance-monitor/          │
└───────────────────────────────┬─────────────────────────────────┘
                                │
               ┌────────────────┴─────────────────┐
               ▼                                  ▼
┌─────────────────────────────┐   ┌───────────────────────────────┐
│  DETECTION LAYER            │   │  POSTURE AUDIT LAYER          │
│                             │   │                               │
│  okta-aws-siem              │   │  iam-auditor-ai               │
│  Stage 1: Okta log ingestion│   │  Static policy analysis       │
│  okta-aws-siem-stage2       │   │  AI risk narrative (Bedrock)  │
│  Stage 2: threat detection  │   │  Async job engine · Flask     │
│  EventBridge · Bedrock      │   │  CRITICAL → SNS alerts        │
│  Terraform · Ansible        │   │                               │
└──────────────┬──────────────┘   └───────────────┬───────────────┘
               │                                  │
               └────────────────┬─────────────────┘
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│                      GRC LAYER                                  │
│                                                                 │
│  grc-access-ai                      grc-compliance-monitor      │
│  (Who should still have access?)    (Are controls passing?)     │
│  Consumes keycloak-iam-lab audit    Validates pam-sim rotations │
│  AI certification advisor           AI risk narrative generator │
│  Bedrock · Guardrails · SQLite      Bedrock · Guardrails        │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│  ENTITLEMENT & AGENT-ACCESS LAYER                               │
│                                                                 │
│  multicloud-identity-governance                                 │
│  (Do Okta, AWS, and GCP agree on who has access?)               │
│  ciem-engine                                                    │
│  (Who holds more permission than they use?)                     │
│  zero-trust-mcp                                                 │
│  (What may an AI agent call, and who decided?)                  │
└─────────────────────────────────────────────────────────────────┘
```

---

## The Ten Projects

### keycloak-iam-lab (Complete)
**The identity provider foundation.**

Deploys a production-grade Keycloak 26.2.4 instance on RHEL 10 under Hyper-V with PostgreSQL 16, TLS hardening, OIDC and SAML 2.0 client configuration, and Python-automated Joiner and Leaver workflows (Mover is manual). Generates real audit events — login failures, provisioning records, session snapshots — stored in a PostgreSQL audit schema for batch reporting; shipping them to the shared data lake is deferred.

Key controls: PCI DSS Req 8.3.4 account lockout configured (5 failures, 30 minutes; engaged in a live test); SQL Query 2 reports repeated login failures. SOC 2 CC6.1 (logical access security). NIST 800-53 AC-2, IA-2, AU-2.

Enterprise equivalent: Microsoft Entra ID, Okta, or any OIDC/SAML identity provider deployment in a regulated environment.

---

### pam-sim (Complete)
**Privileged credential protection and rotation.**

pam-sim vaults and rotates a privileged Linux service-account credential with HashiCorp Vault. AppRole machine identity replaces the root token in its scripts and playbooks; Ansible and Python rotate the password, a `script`-based proxy records the text of sessions routed through it, and a SHA-256 checksum after each rotation flags edits to `rotation.log`. A Flask dashboard reads the audit logs. The original build runs on one RHEL 10 host; a k3s build runs Vault on raft storage with AWS KMS auto-unseal. In the k3s build, Vault's audit events ship hourly to the shared S3 data lake, and the same hourly batch on the VM that runs Vault checks them against alert rules and publishes hits to SNS. Those alerts are not real-time, they stop when the VM is off, and a late or missed rotation is not detected. Planned: a lake-side heartbeat for shipper silence (which would also catch a missed rotation) and scheduled queries (Athena, Lambda, SNS).

Key controls: PCI DSS Req 7, 8, 10. SOX Section 404 — financial system credential lifecycle. NIST 800-53 AC-6, IA-5, AU-9, AU-14. HIPAA Technical Safeguards — TLS transport encryption.

Enterprise equivalent: the credential-vaulting and rotation tier of a PAM platform such as CyberArk EPV or BeyondTrust Password Safe.

---

### okta-aws-siem (Stage 1, superseded by okta-aws-siem-stage2)
**Okta log ingestion foundation.**

Stage 1 of the Okta-to-AWS SIEM: a systemd-managed poller pulls the Okta System Log API every 60 seconds and tracks its cursor in DynamoDB, feeding a Kinesis Firehose, S3, Glue and Athena data lake declared in Terraform and Ansible. It is intentionally passive: it collects and stores events and alerts if collection stops, but does not evaluate them for threats. Its Terraform has never been applied to a live account; the live infrastructure is Stage 2's, which supersedes this repo.

Key controls: PCI DSS Req 1.3, 1.3.1, 8.6.3, 10.5.2. NIST 800-53 SC-7, SC-28, SC-39, AC-6, IA-5, AU-5.

Enterprise equivalent: the log-ingestion tier of a SIEM such as Splunk or Microsoft Sentinel (a data connector plus a durable, queryable store).

---

### okta-aws-siem-stage2 (Complete; live pipeline stopped, static snapshot)
**Event-driven threat detection and AI triage.**

Rebuilds the Stage 1 pipeline under Terraform and adds the detection layer: an EventBridge rule routes Okta authentication failures to a Lambda responder that asks Amazon Bedrock (Claude Sonnet 4.6) for a severity, summary and recommended action, then publishes the enriched alert to SNS. A multi-region CloudTrail trail with Insights adds API-rate anomaly detection, and GitHub Actions runs the Terraform workflow. The data in the lake is a static historical snapshot and the live poller is stopped. The Bedrock triage has run only against synthetic events, and the README documents why event routing cannot receive live Okta events as configured.

Key controls: PCI DSS Req 10.3.4 (partial), 10.5.1. NIST 800-53 SI-4, AC-6, SC-18, AU-11. NIST CSF DE.AE-2.

Enterprise equivalent: Splunk ES, Microsoft Sentinel, or Okta's native ThreatInsight, implemented on AWS-native tooling at near-zero cost.

---

### iam-auditor-ai (Complete)
**Static identity posture analysis.**

Audits AWS IAM policies for least-privilege violations — wildcard actions, missing MFA conditions, stale credentials, privilege escalation paths — before any event fires. Uses an async job engine to decouple scan execution from the browser request path, eliminating timeout failures on large AWS accounts. AI-generated risk narratives via Amazon Bedrock (Claude Sonnet 4.6) with Guardrails enforcement. CRITICAL findings publish to the okta-aws-siem SNS topic for unified alerting. Findings written to `source=iam-auditor/` in the shared S3 data lake.

Key controls: PCI DSS Req 7.2, 8.2. NIST CSF ID.AM-3, PR.AC-1. NIST 800-53 AC-6, IA-5, AC-2. SOX ITGC — access control evidence.

Enterprise equivalent: AWS IAM Access Analyzer, Wiz, or Prisma Cloud — reproduced with open tooling and full compliance documentation.

---

### multicloud-identity-governance (Complete)
**Cross-plane identity reconciliation and entitlement governance.**

Pulls live state from Okta, AWS IAM and GCP, reconciles it against an identity map, and turns drift into findings: orphaned accounts, missing MFA, inactive credentials, GCP service-account key sprawl and ungoverned service accounts. Only inactive AWS keys are auto-remediated, behind a circuit breaker; the other finding types are alert-only or not yet wired into either path. A detection-and-response layer adds Prometheus, Grafana and Alertmanager observability, and findings export to the shared data lake for cross-project Athena correlation with iam-auditor-ai (no live correlation rows have fired yet). Scope is Okta, AWS and GCP; Azure was deferred, so there is no Azure coverage here.

Key controls: not mapped to control IDs in the repo's documentation; the evidence is the reconciliation findings above.

Enterprise equivalent: SailPoint, Saviynt, or another identity governance platform, scoped to Okta, AWS and GCP.

---

### grc-access-ai (Complete)
**Periodic access review and certification.**

Automates the quarterly access certification workflow that SOX and PCI DSS auditors require evidence of. Consumes real access records directly from keycloak-iam-lab's PostgreSQL audit tables — no synthetic data. AI-assisted certification recommendations via Amazon Bedrock with Guardrails, running asynchronously via ThreadPoolExecutor at campaign launch rather than on page load. Immutable advisory state persisted at SQLite write boundary.

Key controls: PCI DSS Req 7 — access review evidence. SOC 2 CC6.1 SoD certification. NIST 800-53 AC-2 — account review. HIPAA § 164.308(a)(3) — access authorization.

Enterprise equivalent: SailPoint IdentityNow, Saviynt, or any IGA platform running access certification campaigns in a regulated environment.

---

### grc-compliance-monitor (Complete)
**Continuous compliance posture scoring.**

Validates that controls are actually operating — not just documented. Ingests AWS Config drift events through EventBridge and a Lambda, assigns each finding a risk level with Bedrock, keeps them in a local SQLite evidence ledger behind a reviewer dashboard, and sends CRITICAL findings over SNS. Its implemented controls are mapped to PCI DSS v4.0, NIST SP 800-53, SOX ITGC, ISO 27001 and the HIPAA Security Rule; SOX, ISO 27001 and HIPAA are mapped, not evaluated by the code. Joining its findings to iam-auditor-ai's audit data through the shared Athena catalog is planned. AI-generated risk narratives per finding. XML context isolation tags defend against indirect prompt injection at the model boundary. PRAGMA schema pre-flight verification eliminates race conditions in automated pipeline runs.

Key controls: PCI DSS Req 10.4.1 — daily log review. NIST 800-53 CA-7 — continuous monitoring. SOX ITGC — control operating effectiveness. HIPAA § 164.308(a)(8) — periodic evaluation.

Enterprise equivalent: AWS Audit Manager, ServiceNow GRC, Archer, or any continuous compliance monitoring platform in a financial or federal environment.

---

### ciem-engine (v0.1, fixture data)
**Least-privilege recommendations from effective permissions.**

Platform sibling to multicloud-identity-governance, not a module inside it. Computes each identity's effective permissions (the union of every attached policy and group membership, hierarchy-aware on GCP), compares them with observed activity, and produces confidence-scored recommendations that are safely simulated before they are suggested. v0.1 runs end to end on synthetic fixture data and makes no live AWS or GCP calls; its correlation with multicloud-identity-governance findings is tested with synthetic findings.

Key controls: not mapped to control IDs in the repo's documentation.

Enterprise equivalent: commercial CIEM products such as Wiz or Tenable Cloud Security.

---

### zero-trust-mcp (Complete, v1)
**Deny-by-default access control for AI agents.**

A zero-trust proxy that sits in front of real MCP servers (Google Drive and Slack in v1) and enforces per-agent-identity allow-lists on every tool call, failing closed, with a full audit trail of approved and denied attempts. 80 tests pass, 3 of which need a private fixtures dataset. Live Google Drive and Slack OAuth proofs and live Athena and Glue provisioning for the shared-lake export are still deferred.

Key controls: not mapped to control IDs in the repo's documentation.

Enterprise equivalent: an API gateway or zero-trust proxy that applies per-identity policy in front of tool servers.

---

## Compliance Framework Coverage

| Framework | keycloak-iam-lab | pam-sim | okta-aws-siem | okta-aws-siem-stage2 | iam-auditor-ai | grc-access-ai | grc-compliance-monitor |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PCI DSS v4.0 | Req 7, 8, 10 | Req 7, 8, 10 | Req 1.3, 8.6.3, 10.5.2 | Req 10.3.4 (partial), 10.5.1 | Req 7, 8 | Req 7 | Req 10 |
| NIST SP 800-53 r5 | AC-2, IA-2, AU-2 | AC-6, IA-5, AU-9 | SC-7, SC-28, SC-39, AC-6, IA-5, AU-5 | SI-4, AC-6, SC-18, AU-11 | AC-6, AC-2 | AC-2 | CA-7 |
| NIST CSF | PR.AC, PR.AT | PR.AC, PR.IP | — | DE.AE-2 | ID.AM, PR.AC | PR.AC | DE.CM |
| SOC 2 / SOX ITGC | CC6.1, CC6.2 | Section 404 | — | — | Access control | CC6.1 SoD | Operating eff. |
| ISO 27001:2022 | A.9, A.12 | A.9, A.10 | — | — | A.9, A.18 | A.9 | A.18 |
| HIPAA | — | Technical safeguards | — | — | — | § 164.308(a)(3) | § 164.308(a)(8) |
| CIS RHEL 10 | 6 controls | — | — | — | — | — | — |
| CIS AWS Foundations | — | — | — | — | — | — | — |

*multicloud-identity-governance, ciem-engine, and zero-trust-mcp are not mapped to control IDs in their documentation, so they have no column.*

---

## Technology Stack

| Layer | Technologies |
|---|---|
| Identity & Access | Keycloak 26.2.4, HashiCorp Vault, OIDC, SAML 2.0, AppRole |
| Infrastructure | RHEL 10, Hyper-V, Podman, systemd, Ansible, Terraform |
| Cloud | AWS IAM, S3, CloudWatch, SNS, Athena, Bedrock, Guardrails, Lambda, EventBridge, Glue, GCP IAM |
| Observability | Prometheus, Grafana, Alertmanager |
| Agent access | Model Context Protocol (MCP) |
| Data | PostgreSQL 16, SQLite, CSV audit reports |
| Automation | Python 3.12, python-keycloak, hvac, boto3, Ansible playbooks |
| Security | TLS (RSA-4096 CA, RSA-2048 server), SHA-256 tamper evidence, SELinux |
| Web | Flask, JavaScript polling, Bedrock Claude Sonnet 4.6 |
| Compliance | PCI DSS v4.0, NIST 800-53 r5, NIST CSF, SOX ITGC, ISO 27001:2022, HIPAA, CIS Benchmarks |

---

## Industry Applicability

**Financial Services** — PCI DSS Req 7, 8, and 10 coverage maps directly to card processing environments, ACH/SWIFT credential management, and the access certification requirements of institutions like Capital One, Freddie Mac, and Fannie Mae. The PAM simulation's automated credential rotation provides a working blueprint for payment gateway account management without manual administrator intervention.

**Healthcare** — HIPAA Technical Safeguards coverage across pam-sim (TLS transport encryption), grc-access-ai (access authorization), and grc-compliance-monitor (periodic evaluation) maps to the access control requirements of health systems, payers, and any organization handling PHI under the Security Rule.

**Federal Contracting / Government Adjacent** — NIST SP 800-53 r5 coverage across the compliance-mapped projects aligns with FedRAMP Moderate baseline requirements. The platform's control documentation format — framework, control ID, implementation evidence — mirrors the System Security Plan (SSP) artifacts required by Deloitte Federal, Booz Allen, SAIC, Leidos, and Accenture Federal for their IAM and GRC practice areas.

---

## Build Philosophy

Every project in this platform was built the way production systems are built. Not configured through a UI and screenshot, but scripted, version controlled, documented, and hardened.

That means:
- Infrastructure as code where cloud resources are involved
- No hardcoded credentials anywhere in the commit history
- Compliance controls documented at the control ID level, not just named
- Real audit events wherever a live source exists, and clearly labelled fixture data where it doesn't
- Failures documented alongside solutions — because real engineering includes both

The goal is not a lab that demonstrates familiarity with tools. It is a platform that demonstrates readiness to operate in environments where a misconfigured identity policy costs millions, a failed audit costs more, and the people responsible are expected to have built something like this before.

---

## Repository Index

| Project | Repository | Status |
|---|---|---|
| keycloak-iam-lab | [github.com/ReneeBuildsTech/keycloak-iam-lab](https://github.com/ReneeBuildsTech/keycloak-iam-lab) | Complete |
| pam-sim | [github.com/ReneeBuildsTech/pam-sim](https://github.com/ReneeBuildsTech/pam-sim) | Complete |
| okta-aws-siem | [github.com/ReneeBuildsTech/okta-aws-siem](https://github.com/ReneeBuildsTech/okta-aws-siem) | Superseded by okta-aws-siem-stage2 |
| okta-aws-siem-stage2 | [github.com/ReneeBuildsTech/okta-aws-siem-stage2](https://github.com/ReneeBuildsTech/okta-aws-siem-stage2) | Complete; live pipeline stopped, static snapshot |
| iam-auditor-ai | [github.com/ReneeBuildsTech/iam-auditor-ai](https://github.com/ReneeBuildsTech/iam-auditor-ai) | Complete |
| multicloud-identity-governance | [github.com/ReneeBuildsTech/multicloud-identity-governance](https://github.com/ReneeBuildsTech/multicloud-identity-governance) | Complete |
| grc-access-ai | [github.com/ReneeBuildsTech/grc-access-ai](https://github.com/ReneeBuildsTech/grc-access-ai) | Complete |
| grc-compliance-monitor | [github.com/ReneeBuildsTech/grc-compliance-monitor](https://github.com/ReneeBuildsTech/grc-compliance-monitor) | Complete |
| ciem-engine | [github.com/ReneeBuildsTech/ciem-engine](https://github.com/ReneeBuildsTech/ciem-engine) | v0.1, fixture data |
| zero-trust-mcp | [github.com/ReneeBuildsTech/zero-trust-mcp](https://github.com/ReneeBuildsTech/zero-trust-mcp) | Complete, v1 |

---

## About

Built by Renee. An identity and compliance engineer focused on the intersection of access governance, security automation, and regulatory compliance in financial services, healthcare & federal environments.

Portfolio: [reneebuilds.com](https://reneebuilds.com)
GitHub: [github.com/ReneeBuildsTech](https://github.com/ReneeBuildsTech)

---

*ReneeBuilds Identity & Compliance Platform — all projects built on RHEL 10, AWS, and open-source tooling. No vendor licensing required to reproduce.*
