# Security Policy

## Scope and purpose

This repository is a **portfolio/lab project** demonstrating a privileged access management (PAM) architecture — HashiCorp Vault, AppRole machine identity, Ansible/Python credential rotation, and privileged session capture — built for demonstration and learning purposes. It is not a production system, has no SLA, and is not intended to safeguard real production credentials. See [THREAT_MODEL.md](THREAT_MODEL.md) for the full threat analysis and [Known Limitations & Production Delta](README.md#known-limitations--production-delta) in the README for exactly which production hardening steps are intentionally out of scope here.

## Supported versions

This is a single-branch lab project (`main`) with no maintained release lines. Only the current state of `main` is supported; there are no backported security fixes to prior tags.

## Reporting a vulnerability

If you find a security issue in this repository — including a real credential accidentally left in a commit, a path traversal, an injection vector in the rotation scripts, or anything else — please report it privately rather than opening a public issue:

- Open a [private GitHub security advisory](https://github.com/ReneeBuildsTech/pam-sim/security/advisories/new) on this repository, or
- Contact via [reneebuilds.com/contact](https://reneebuilds.com/contact.html)

Please include: the affected file/line, a description of the impact, and reproduction steps if applicable. This is a solo-maintained portfolio project, so response times are best-effort rather than guaranteed — but every report will get a reply.

## What's out of scope for reports

Findings already tracked in [THREAT_MODEL.md §6](THREAT_MODEL.md#6-residual-risks--known-gaps) and the README's Known Limitations table (e.g., single-node Vault with no HA, self-signed TLS on the Flask dashboard, no SIEM integration) are known, documented, and intentional simplifications for a lab environment — no need to report those unless you've found a way to exploit them that isn't already captured there.
