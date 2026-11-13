# ReneeBuilds Identity & Compliance Platform

**A full-lifecycle identity security and compliance engineering portfolio targeting financial services, healthcare, and federal contracting environments.**

---

## What This Platform Is

Most security portfolios are a collection of isolated labs. This one is different.

The ReneeBuilds Identity & Compliance Platform is six projects engineered to work as a single, continuous system — from provisioning an identity on day one to auditing its policy posture years later. Each project solves a distinct layer of the identity security problem. Together they answer the question that matters in regulated industries:

> *"Can you build, secure, and govern an identity infrastructure that would survive a PCI DSS assessment, a SOX audit, or a FedRAMP review?"*

The answer is documented here, in working code, mapped to compliance controls, and deployable from scratch.

---

## The Problem This Platform Solves

In financial services, healthcare, and federal environments, identity is the primary attack surface. Stolen credentials drive 80%+ of breaches. Misconfigured access policies are the leading cause of cloud data exposure. Regulators — PCI DSS, HIPAA, SOX, NIST 800-53, FedRAMP — all converge on the same requirement: you must be able to prove who has access, what they're allowed to do, and that you're continuously watching.

Most organizations have point solutions — a Keycloak instance here, a PAM tool there, a compliance spreadsheet somewhere. What they rarely have is a connected system where every layer produces evidence that feeds the next.

This platform builds that connected system from the ground up.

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
│  51 compliance controls         Ansible automation · TLS        │
└────────────────────────┬────────────────────┬───────────────────┘
                         │                    │
                         ▼                    ▼
┌─────────────────────────────────────────────────────────────────┐
│                   SHARED AUDIT DATA LAKE                        │
│                                                                 │
│           AWS S3  ·  Amazon Athena  ·  AWS SNS                  │
│                                                                 │
│   source=keycloak/   source=pam-sim/   source=iam-auditor/      │
│   source=okta/       source=grc-cert/  source=compliance-mon/   │
└────────────────────────┬────────────────────────────────────────┘
                         │
          ┌──────────────┴──────────────┐
          ▼                             ▼
┌─────────────────────┐     ┌──────────────────────────┐
│  DETECTION LAYER    │     │  POSTURE AUDIT LAYER      │
│                     │     │                           │
│  okta-aws-siem      │     │  iam-auditor-ai           │
│  Runtime identity   │     │  Static policy analysis   │
│  threat detection   │     │  AI risk narrative (Bedrock│
│  CloudWatch · SNS   │     │  Async job engine · Flask  │
│  Terraform · Ansible│     │  CRITICAL → SNS alerts    │
└──────────┬──────────┘     └───────────┬───────────────┘
           │                            │
           └──────────────┬─────────────┘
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
```

---

## The Six Projects

### keycloak-iam-lab (Complete)
**The identity provider foundation.**

Deploys a production-grade Keycloak 26.2.4 instance on RHEL 10 under Hyper-V with PostgreSQL 16, TLS hardening, OIDC and SAML 2.0 client configuration, and a Python-automated Joiner-Mover-Leaver lifecycle. Generates real audit events — login failures, provisioning records, session snapshots — that feed the platform's shared data lake and the grc-access-ai certification workflow downstream.

Key controls: PCI DSS Req 8.3.4 brute-force detection confirmed via live finding (12 LOGIN_ERROR events, 31 minutes). SOX CC6.1 SoD enforcement. NIST 800-53 AC-2, IA-2, AU-2.

Enterprise equivalent: Microsoft Entra ID, Okta, or any OIDC/SAML identity provider deployment in a regulated environment.

---

### pam-sim (Complete)
**Privileged credential protection and rotation.**

Simulates a CyberArk-equivalent Privileged Access Management environment using HashiCorp Vault with KV secrets engine, AppRole authentication, Ansible-automated credential rotation, TLS-secured API endpoints, SHA-256 tamper-evident audit logs, and a Flask audit dashboard. Replaces static root tokens and hardcoded credentials with scoped, time-bound machine identities.

Key controls: PCI DSS Req 7, 8, 10. SOX Section 404 — financial system credential lifecycle. NIST 800-53 AC-6, IA-5, AU-9, AU-14. HIPAA Technical Safeguards — TLS transport encryption.

Enterprise equivalent: CyberArk EPV, BeyondTrust Password Safe, or any enterprise PAM platform managing privileged account rotation in financial or healthcare infrastructure.

---

### okta-aws-siem (Complete)
**Runtime identity threat detection.**

Deploys an AWS-native SIEM pipeline that polls Okta system logs via API, applies threat detection rules — impossible travel, credential stuffing patterns, privilege escalation in motion — and routes alerts through CloudWatch and SNS. Infrastructure provisioned via Terraform. Cursor-based state management ensures no event is dropped across polling cycles. Feeds the platform's shared S3 data lake at `source=okta/`.

Key controls: PCI DSS Req 10.2, 10.6. NIST CSF DE.CM-3, RS.RP-1. NIST 800-53 AU-2, AU-9, SI-12. SOX ITGC — continuous monitoring.

Enterprise equivalent: Splunk ES, Microsoft Sentinel, or Okta's native ThreatInsight — implemented on AWS-native tooling at near-zero cost.

---

### iam-auditor-ai (Complete)
**Static identity posture analysis.**

Audits AWS IAM policies for least-privilege violations — wildcard actions, missing MFA conditions, stale credentials, privilege escalation paths — before any event fires. Uses an async job engine to decouple scan execution from the browser request path, eliminating timeout failures on large AWS accounts. AI-generated risk narratives via Amazon Bedrock (Claude Haiku 3.5) with Guardrails enforcement. CRITICAL findings publish to the okta-aws-siem SNS topic for unified alerting. Findings written to `source=iam-auditor/` in the shared S3 data lake.

Key controls: PCI DSS Req 7.2, 8.2. NIST CSF ID.AM-3, PR.AC-1. NIST 800-53 AC-6, IA-5, AC-2. SOX ITGC — access control evidence.

Enterprise equivalent: AWS IAM Access Analyzer, Wiz, or Prisma Cloud — reproduced with open tooling and full compliance documentation.

---

### grc-access-ai (Complete)
**Periodic access review and certification.**

Automates the quarterly access certification workflow that SOX and PCI DSS auditors require evidence of. Consumes real access records directly from keycloak-iam-lab's PostgreSQL audit tables — no synthetic data. AI-assisted certification recommendations via Amazon Bedrock with Guardrails, running asynchronously via ThreadPoolExecutor at campaign launch rather than on page load. Immutable advisory state persisted at SQLite write boundary.

Key controls: PCI DSS Req 7 — access review evidence. SOX CC6.1 SoD certification. NIST 800-53 AC-2 — account review. HIPAA § 164.308(a)(3) — access authorization.

Enterprise equivalent: SailPoint IdentityNow, Saviynt, or any IGA platform running access certification campaigns in a regulated environment.

---

### grc-compliance-monitor (Complete)
**Continuous compliance posture scoring.**

Validates that controls are actually operating — not just documented. Ingests pam-sim rotation logs and tamper-evidence hashes, iam-auditor-ai IAM audit findings, and cross-project Athena query results to produce a continuous compliance score across PCI DSS, NIST 800-53, SOX, and HIPAA control families. AI-generated risk narratives per finding. XML context isolation tags defend against indirect prompt injection at the model boundary. PRAGMA schema pre-flight verification eliminates race conditions in automated pipeline runs.

Key controls: PCI DSS Req 10.6 — daily log review. NIST 800-53 CA-7 — continuous monitoring. SOX ITGC — control operating effectiveness. HIPAA § 164.308(a)(8) — periodic evaluation.

Enterprise equivalent: ServiceNow GRC, Archer, or any continuous compliance monitoring platform in a financial or federal environment.

---

## Compliance Framework Coverage

| Framework | keycloak-iam-lab | pam-sim | okta-aws-siem | iam-auditor-ai | grc-access-ai | grc-compliance-monitor |
|---|---|---|---|---|---|---|
| PCI DSS v4.0 | Req 7, 8, 10 | Req 7, 8, 10 | Req 10 | Req 7, 8 | Req 7 | Req 10 |
| NIST SP 800-53 r5 | AC-2, IA-2, AU-2 | AC-6, IA-5, AU-9 | AU-2, SI-12 | AC-6, AC-2 | AC-2 | CA-7 |
| NIST CSF | PR.AC, PR.AT | PR.AC, PR.IP | DE.CM, RS.RP | ID.AM, PR.AC | PR.AC | DE.CM |
| SOX ITGC | CC6.1, CC6.2 | Section 404 | Continuous mon. | Access control | CC6.1 SoD | Operating eff. |
| ISO 27001:2022 | A.9, A.12 | A.9, A.10 | A.12, A.16 | A.9, A.18 | A.9 | A.18 |
| HIPAA | — | Technical safeguards | — | — | § 164.308(a)(3) | § 164.308(a)(8) |
| CIS RHEL 10 | 6 controls | — | — | — | — | — |
| CIS AWS Foundations | — | — | — | — | — | — |

---

## Technology Stack

| Layer | Technologies |
|---|---|
| Identity & Access | Keycloak 26.2.4, HashiCorp Vault, OIDC, SAML 2.0, AppRole |
| Infrastructure | RHEL 10, Hyper-V, Podman, systemd, Ansible, Terraform |
| Cloud | AWS IAM, S3, CloudWatch, SNS, Athena, Bedrock, Guardrails |
| Data | PostgreSQL 16, SQLite, CSV audit reports |
| Automation | Python 3.12, python-keycloak, hvac, boto3, Ansible playbooks |
| Security | TLS (RSA-4096 CA, RSA-2048 server), SHA-256 tamper evidence, SELinux |
| Web | Flask, JavaScript polling, Bedrock Claude Haiku 3.5 |
| Compliance | PCI DSS v4.0, NIST 800-53 r5, NIST CSF, SOX ITGC, ISO 27001:2022, HIPAA, CIS Benchmarks |

---

## Industry Applicability

**Financial Services** — PCI DSS Req 7, 8, and 10 coverage maps directly to card processing environments, ACH/SWIFT credential management, and the access certification requirements of institutions like Capital One, Freddie Mac, and Fannie Mae. The PAM simulation's automated credential rotation provides a working blueprint for payment gateway account management without manual administrator intervention.

**Healthcare** — HIPAA Technical Safeguards coverage across pam-sim (TLS transport encryption), grc-access-ai (access authorization), and grc-compliance-monitor (periodic evaluation) maps to the access control requirements of health systems, payers, and any organization handling PHI under the Security Rule.

**Federal Contracting / Government Adjacent** — NIST SP 800-53 r5 coverage across all six projects aligns with FedRAMP Moderate baseline requirements. The platform's control documentation format — framework, control ID, implementation evidence — mirrors the System Security Plan (SSP) artifacts required by Deloitte Federal, Booz Allen, SAIC, Leidos, and Accenture Federal for their IAM and GRC practice areas.

---

## Build Philosophy

Every project in this platform was built the way production systems are built — not configured through a UI and screenshotted, but scripted, version-controlled, documented, and hardened.

That means:
- Infrastructure as code where cloud resources are involved
- No hardcoded credentials anywhere in the commit history
- Compliance controls documented at the control ID level, not just named
- Real audit events, not synthetic data, feeding downstream systems
- Failures documented alongside solutions — because real engineering includes both

The goal is not a lab that demonstrates familiarity with tools. It is a platform that demonstrates readiness to operate in environments where a misconfigured identity policy costs millions, a failed audit costs more, and the people responsible are expected to have built something like this before.

---

## Repository Index

| Project | Repository | Status |
|---|---|---|
| keycloak-iam-lab | [github.com/ReneeBuildsTech/keycloak-iam-lab](https://github.com/ReneeBuildsTech/keycloak-iam-lab) | Complete |
| pam-sim | [github.com/ReneeBuildsTech/pam-sim](https://github.com/ReneeBuildsTech/pam-sim) | Complete |
| okta-aws-siem | [github.com/ReneeBuildsTech/okta-aws-siem](https://github.com/ReneeBuildsTech/okta-aws-siem) | Complete |
| iam-auditor-ai | [github.com/ReneeBuildsTech/iam-auditor-ai](https://github.com/ReneeBuildsTech/iam-auditor-ai) | Complete |
| grc-access-ai | [github.com/ReneeBuildsTech/grc-access-ai](https://github.com/ReneeBuildsTech/grc-access-ai) | Complete |
| grc-compliance-monitor | [github.com/ReneeBuildsTech/grc-compliance-monitor](https://github.com/ReneeBuildsTech/grc-compliance-monitor) | Complete |

---

## About

Built by Renee — an identity and compliance engineer focused on the intersection of access governance, security automation, and regulatory compliance in financial services, healthcare, and federal environments.

Portfolio: [reneebuilds.com](https://reneebuilds.com)
GitHub: [github.com/ReneeBuildsTech](https://github.com/ReneeBuildsTech)

---

*ReneeBuilds Identity & Compliance Platform — all projects built on RHEL 10, AWS, and open-source tooling. No vendor licensing required to reproduce.*
