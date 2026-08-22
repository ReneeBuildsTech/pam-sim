# pam-sim Wave 2 — Scope Session

Status: **Draft, not started.** No build work has begun. This document
exists to pin down priority order and the decisions that need to be
made *before* build starts, not discovered mid-build.

Grounded in a live audit conducted this session — `kubectl get`,
`vault status`, live pod logs, live audit-log correlation — not in
`k8s/README.md`'s own claims, which turned out to be significantly
stale (see "Why this audit mattered" below). Every priority item below
cites the specific live evidence it's based on.

## Why this audit mattered

`k8s/README.md`'s opening line claims: *"Mostly a build pass — most of
this has not been applied to the live cluster... Everything else below
is still unapplied."* That's false as of this session. Live check:
`vault-0` has been `1/1 Running` and unsealed for 4+ days
(`Active Since: 2026-08-17T21:46:31Z`), the Agent Injector is running,
Prometheus/Grafana/Pushgateway are all up, and the `rotate-password`
CronJob has been executing on its real schedule with 3 completed Jobs.
Vault's own audit log confirms KV, Kubernetes auth, and AppRole were
all provisioned live on 2026-08-18. This isn't a nitpick — item 1
below exists *because* the audit went past the README's claims and
checked real Job logs instead of trusting `Complete` status.

## Priority order

### 1. Vault Agent Injector TLS/caBundle sync — the anchor item

**Real finding, not hypothetical**: of the 3 completed `rotate-password`
Jobs, 2 failed to get a Vault token injected at all — no
`vault-agent-init` container was even created in the pod — while
`kubectl get jobs` reported all 3 as `Complete 1/1`. The failing pods'
own logs show `[ERROR] Neither an Injector token file nor
VAULT_ROLE_ID / VAULT_SECRET_ID are available`; Prometheus confirms
`pam_sim_rotation_total{result="failure"} = 1` live right now.

Timestamp-correlated against the injector's own logs, exactly:
- Job `...29785380` created `2026-08-20T01:52:05Z` → injector logs
  `[ERROR] handler: http: TLS handshake error ... remote error: tls:
  bad certificate` at `2026-08-20T01:52:05.048Z` — same second. **Failed.**
- Injector logs `[INFO] handler.certwatcher: Updated certificate
  bundle received` at `2026-08-20T18:20:03.994Z`.
- Job `...29786820` created `2026-08-20T18:33:17Z`, 13 minutes after
  that cert update. **Succeeded** — the only one of the three that did.
- Job `...29788260` created `2026-08-21T20:30:44Z` → injector logs the
  identical `bad certificate` error at `2026-08-21T20:30:44.872Z` —
  same second again. **Failed.**

The injector pod has **zero restarts** across this whole window — this
isn't a pod-restart artifact, it's the running injector's own
`-tls-auto` self-managed cert periodically drifting out of sync with
what the live `MutatingWebhookConfiguration`'s `caBundle` field holds.
Confirmed live: `failurePolicy: Ignore` on that webhook — so when the
TLS handshake fails, Kubernetes doesn't block or log an admission
error, it silently lets the pod through unmutated. Two failure modes
compound here, and both need scoping:

**Root cause to investigate before picking a fix** — not yet
determined, needs its own investigation pass at build time, framed
as a real open question rather than pre-decided:
- Is this a known upstream timing issue with `vault-k8s`'s `-tls-auto`
  self-rotation (the injector regenerates its serving cert on an
  internal interval and re-patches `caBundle` via a separate API call —
  is there a documented race between those two steps in the version
  pinned here, `vault-k8s:1.7.6`)?
- Or a local misconfiguration — a rotation interval set (or defaulting)
  shorter than expected, a delay in the injector's own `caBundle`-patch
  RBAC/retry path, something specific to this cluster's k3s API server
  timing?

**Fix options to weigh, not pre-select:**
- **cert-manager-issued certs for the injector** — removes the
  self-rotation entirely, hands cert lifecycle to a purpose-built
  controller instead of the injector managing its own. Real cost: a
  new dependency (cert-manager isn't installed anywhere on this
  cluster yet) for one workload.
- **A sidecar/init pattern that keeps `caBundle` explicitly synced** —
  smaller footprint than cert-manager, but is essentially re-building
  what `-tls-auto` already does, just more visibly — worth asking
  whether that's actually more reliable or just differently fragile.
- **`failurePolicy: Ignore` → `Fail`, at minimum** — does not fix the
  root cause. Makes the failure loud (pod creation blocked, a visible
  admission error) instead of silent. Worth doing regardless of which
  other fix is chosen, since "loud failure" is strictly better than
  "silent failure" even as an interim state — but not a substitute for
  fixing the underlying cert-sync issue, since `Fail` would then start
  blocking legitimate pod creation during every drift window instead
  of just degrading rotation silently.

**Related but separate — the rotation script's own masking behavior**:
independent of the injector issue, `rotate_password.py` currently
catches "no token available" and exits 0 with a logged error rather
than a non-zero exit. Even after the injector is fixed, this is its
own bug: a Job should fail loudly (non-zero exit, `Failed` status
visible in `kubectl get jobs`) when it can't authenticate, not
silently report `Complete`. Scope as its own fix, not folded into the
injector work — they're two independent points where a real failure
gets swallowed.

### 2. RBAC + NetworkPolicy hardening

Same audit-driven pattern as keycloak-iam-lab and grc-access-ai's own
Wave 2 passes — confirmed live, not assumed:

- **No `NetworkPolicy` objects exist in `pam-sim` at all** — fully
  open namespace, same state keycloak/grc-p1 were in before their own
  hardening pass.
- **No namespaced `Role`/`RoleBinding` exists.** Two `ClusterRoleBinding`s
  are legitimately needed and already correct: `pam-sim-vault-agent-injector`
  (webhook-patch) and `pam-sim-vault-auth-delegator` (`system:auth-delegator`,
  required for Vault's Kubernetes auth method to call `TokenReview`).
- **`grafana`, `prometheus`, `pushgateway` all run as `default`** SA,
  no `automountServiceAccountToken` setting — identical starting state
  to what the keycloak/grc-p1 audit found for their own non-API
  workloads, which all resolved to `automountServiceAccountToken: false`.
  Same audit needs to happen here per-workload before assuming that's
  the right call for each one (e.g., confirm Prometheus here really
  has no `kubernetes_sd_configs`, the same check that mattered in the
  other two repos).
- `vault`, `vault-agent-injector`, `rotate-password` already have their
  own dedicated SAs — that part doesn't need rework, just NetworkPolicy
  coverage.

**Sequencing concern, see "Architecture decisions" below**: the
Agent Injector's webhook is reached by the API server making an
outbound call *to* the injector Service — a default-deny NetworkPolicy
applied to that pod without an explicit allow-rule for the API server
could itself reproduce a version of item 1's silent-failure symptom
(admission calls blocked instead of TLS-failing, but `failurePolicy:
Ignore` would hide either one the same way). This needs the same
"decide before applying" discipline as the containerd.sock
work — not something to find out by trial and error against the
injector that's already fragile.

### 3. CronJob schedule — a deliberate decision, not a leftover

**Done (2026-08-22).** `k8s/rotation-cronjob/cronjob.yaml`'s `0 3 * * *`
stays as-is — no schedule change. What changed is that it's now a stated
decision instead of a placeholder: daily, at 03:00 (a low-traffic window
on this lab cluster), is a reasonable balance for a single service
credential — frequent enough to bound blast radius on a leak, infrequent
enough that a rotation failure has a realistic daily window to get caught
before it matters, with no compliance driver in this lab demanding
anything shorter. Rationale recorded directly in the CronJob's own
`spec.schedule` comment, same treatment the Postgres version pin got
elsewhere this Wave.

### 4. Rotation image registry gap

**Done (2026-08-22).** Confirmed live: no Jenkinsfile anywhere in this
repo, and no CI/CD need demonstrated at this project's scope — stays a
manual `podman build` + `podman save` + `k3s ctr images import` step,
now documented as an exact 3-command sequence directly in
`k8s/rotation-cronjob/cronjob.yaml`'s own comment. Image pinned to
`:v1`, not `:latest`.

Tested rather than assumed: pinning the tag does **not** by itself fix
containerd/kubelet image GC eligibility (that's based on image ID and
last-used time, not the tag string) — confirmed this node's kubelet
image GC thresholds (85% high / 80% low, both defaults) and real disk
usage (65% at test time), meaning standard threshold-triggered GC
structurally can't fire right now regardless of tag. Also deleted every
Job/pod referencing the image and confirmed it survived a real 2-minute
fully-unreferenced window — ruling out simple reference-count-based
reclaim as an immediate trigger. The original Wave 1 "vanished between
test runs" event's exact cause remains unconfirmed (couldn't be
reproduced under current conditions) — what this item actually delivers
is disk-headroom awareness plus a fast, deterministic re-seed path if it
ever recurs, not a claim of permanent GC-immunity.

### 5. README correction

`k8s/README.md`'s opening claim is not just outdated, it actively
contradicts its own "Known gaps" section further down and current live
state — worth fixing early in the Wave rather than at the end, since
it's actively misleading anyone (including future work in this repo)
who reads only the top of the file. Scope: correct the intro to
reflect what's actually live (per this audit), leave the detailed
build-log content below as-is where it's still accurate.

## Architecture decisions to resolve in this scope session, before build starts

- **Injector fix approach**: cert-manager vs. a sidecar/caBundle-sync
  pattern vs. `failurePolicy: Fail` as the only change. Pick one before
  starting item 1's build, not mid-build — same discipline as every
  other Wave 2 item this session.
- **Sequencing of item 1 vs. item 2**: does the NetworkPolicy work
  happen before or after the injector fix? The injector issue is
  higher real-world value (it's actively, silently failing rotations
  right now), but applying a default-deny NetworkPolicy to the
  injector or its traffic path before its own TLS issue is resolved
  risks compounding two failure modes in a way that's harder to
  diagnose. Leaning toward injector-fix-first, but this should be an
  explicit call made here, not an assumption carried into build.
- **Recording plan**: per this project's established
  asciinema/OBS/gitleaks workflow — confirm before build starts which
  parts of Wave 2 get recorded and that the gitleaks pre-commit/pre-
  recording check is in place, consistent with how this repo already
  treats credential exposure as a first-class concern (see
  `CHANGELOG.md`'s `[Unreleased]` section — the root-token revocation,
  git history scrub, and the deleted `backups/env.bak` incident).

## Open items — needs Renee's input directly, not a guess

- **`create-kms-key.sh` was apparently never run via this repo's own
  automation** (`k8s/README.md` explicitly says "not run this pass"),
  yet live `vault status` shows genuine, active KMS auto-unseal
  (`Seal Type: awskms`, `Sealed: false`, confirmed working since
  `2026-08-17T21:46:31Z`). Either the key was created manually outside
  this repo's scripts, an existing KMS key from elsewhere was reused,
  or there's a real gap between what the automation claims and what's
  actually configured in AWS. **Not resolving this by guessing** — needs
  to be asked directly before Wave 2 build starts, since it affects
  whether `aws/kms-vault-unseal/create-kms-key.sh` is dead code, needs
  updating to reference an existing key, or something else entirely.

## Not in scope for this pass

Everything else in `k8s/README.md`'s "Known gaps" list that isn't
above (the unauthenticated Vault metrics endpoint, the AppRole login
failures Grafana panel needing a log pipeline, `rotation.log` not
persisting across ephemeral Job pods) stays open, unchanged, and
un-scoped this Wave — flagged in the audit, not silently dropped, but
not pulled into Wave 2's priority list without being asked for.
