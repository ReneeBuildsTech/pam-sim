# pam-sim Wave 2 Build Log

Format matches keycloak-iam-lab/grc-access-ai's own `docs/WAVE2_BUILD_LOG.md`
— same discipline: live verification over config review, negative
tests proven not asserted, corrections documented in the open. See
`wave2-scope-session.md` for the full Wave 2 priority list this work
comes from.

## 1. Agent Injector `failurePolicy: Ignore` → `Fail` (2026-08-22)

Item 1, step 1 of the scope session: the interim loud-failure fix,
ahead of the durable cert-manager work (deliberately not started this
pass — see "What's next" below).

### 1.1 Located and confirmed current state

`kubectl get mutatingwebhookconfiguration pam-sim-vault-agent-injector-cfg`
confirmed `failurePolicy: Ignore` live, matching
`k8s/vault-injector/02-mutatingwebhookconfiguration.yaml`. Full live
object captured to a scratch file first (rollback reference, includes
the live `caBundle` — see 1.2 for why that mattered).

Also confirmed the blast radius before touching anything:
`kubectl get namespaces -l vault-injection=enabled` → only `pam-sim`
matches. Whatever this change does, it's scoped to this one namespace,
not cluster-wide.

### 1.2 Applied — surgically, not via a full `kubectl apply`

`k8s/vault-injector/02-mutatingwebhookconfiguration.yaml`'s own
`caBundle` field is deliberately an empty placeholder in the
committed file — the injector patches the *live* object with its
self-generated CA at startup (documented in the file's own header
comment). A plain `kubectl apply -f` of the edited file would have
overwritten the live, working `caBundle` back to empty, which would
have caused the exact failure this change is trying to make loud —
except caused by this change itself, immediately, rather than by real
drift.

Used a scoped JSON patch instead, touching only the one field:

```
kubectl patch mutatingwebhookconfiguration pam-sim-vault-agent-injector-cfg \
  --type='json' -p='[{"op": "replace", "path": "/webhooks/0/failurePolicy", "value": "Fail"}]'
```

Confirmed live: `failurePolicy: Fail`, `caBundle` length unchanged
(1136 bytes, before and after) — the patch touched exactly the one
field intended.

`k8s/vault-injector/02-mutatingwebhookconfiguration.yaml` updated to
match (`failurePolicy: Fail`), with the header comment rewritten to
document why — the file previously flagged this exact change as a
hypothetical ("revisit to Fail if agent-injected secrets become
load-bearing..."); that hypothetical is now a confirmed real incident,
documented below.

### 1.3 Verification — and a real, live, currently-active problem found in the process

**Attempted the planned test first**: rather than force the real
`rotate-password` CronJob to run out of schedule, created a throwaway
`Pod` (`injector-failpolicy-test`, in scratch, never committed)
mirroring the CronJob's exact injection annotations, `serviceAccountName:
rotate-password`, and the same `vault-ca` volume mount — but running
`busybox sleep 300` instead of the real rotation image, so it would
exercise the identical webhook/injection path without ever calling
Vault's write API or touching the real rotation metrics. This was
meant to be the "confirm a real successful injection still works"
test for step 4.

**It didn't succeed — and not because of anything wrong with the
`Fail` change:**

```
Error from server (InternalError): error when creating ...: Internal error
occurred: failed calling webhook "vault.hashicorp.com": failed to call
webhook: Post "https://pam-sim-vault-agent-injector-svc.pam-sim.svc:443/mutate?timeout=10s":
tls: failed to verify certificate: x509: certificate has expired or is
not yet valid: current time 2026-08-21T21:51:11-04:00 is after
2026-08-21T18:20:03Z
```

**The injector's self-rotated cert has genuinely expired, right now,
independent of anything this session did.** Cross-referenced against
the injector's own logs: `[INFO] handler.certwatcher: Updated
certificate bundle received` at `2026-08-20T18:20:03.994Z` — the exact
timestamp the API server's error reports as the cert's `NotAfter`,
`2026-08-21T18:20:03Z`, is precisely 24 hours later. No newer
`certwatcher` log line exists since — the cert was issued with what
looks like a ~24h lifetime and was never renewed before expiry. This
is real, specific, timestamped evidence for the "known upstream timing
issue vs. local misconfiguration" question `wave2-scope-session.md`
flagged as needing investigation before picking a durable fix — it
looks structurally like the self-rotation isn't renewing proactively
ahead of a short cert lifetime, not a one-off race.

**Checked the actual blast radius live, not assumed**: a second test,
a completely plain pod with zero vault annotations
(`kubectl run plain-test --image=busybox ...`), got the **identical**
rejection. Confirmed: the webhook's TLS failure blocks the admission
call itself, before the injector's handler ever gets to check for the
inject annotation — so **right now, this namespace cannot create any
pod at all**, not just ones requesting injection. This is exactly the
tradeoff flagged in the manifest's own updated comment as a
theoretical risk of this change — now confirmed real and currently
active, not hypothetical.

**Both test pod-creation attempts were rejected before the API server
ever persisted a `Pod` object** — confirmed via `kubectl get pods`
immediately after each attempt (`NotFound`) and again at the end of
this session (no `injector-failpolicy-test` or `plain-test` object
exists). No cleanup needed; nothing was left behind.

### 1.4 Honest status against the original ask

- **Step 5 (prove `Fail` actually blocks, not just configured)**:
  **proven, and more rigorously than planned.** The original plan was
  a deliberate, reversible `caBundle` mismatch to force a controlled
  test. That turned out to be unnecessary — the real, currently-active
  cert expiry produced the exact same failure mode organically, twice,
  against two different pods (one with real injection annotations, one
  without), both cleanly rejected with a clear, informative error
  instead of silently passing through. This is stronger evidence than
  a staged test would have been: it's proof against the actual live
  failure, not a simulated one.
- **Step 4 (confirm a real successful injection is unaffected by this
  change)**: **not verified — could not be, honestly.** The system is
  not currently in the "cert in sync" state this test needed. This
  isn't a gap in the verification method; the precondition for the
  test doesn't currently hold. Flagging plainly rather than claiming
  this was checked when it wasn't.
- **Step 3 (trigger a real pod creation requiring injection, without
  forcing the CronJob off-schedule)**: the throwaway-pod approach
  avoided needing to force an out-of-cycle CronJob run, as asked. It
  just didn't get the chance to prove the success path, for the reason
  above.

## 2. Injector restart — interim recovery from today's expired-cert instance (2026-08-22)

**Scope, explicit**: this resolves *today's specific expired-cert
incident* using the injector's own existing `-tls-auto` self-rotation
mechanism (a pod restart forces it to generate a new CA/cert
immediately). It does **not** fix the underlying root cause — a cert
lifetime that appears to be ~24h with no proactive renewal before
expiry (see §1.3) — that's what the eventual cert-manager work is for,
not started here.

### 2.1 Restart, and a second real finding: `failurePolicy: Fail` deadlocks the injector's own recreation

`kubectl rollout restart deployment vault-agent-injector` correctly
triggered a new ReplicaSet (`vault-agent-injector-7fddb57dbb`) — which
then sat at `0/1`, repeatedly failing to create its pod:

```
Error creating: Internal error occurred: failed calling webhook "vault.hashicorp.com":
failed to call webhook: ... tls: failed to verify certificate: x509:
certificate has expired or is not yet valid ...
```

**Root cause of the stall, confirmed via `kubectl get events`, not
assumed**: the injector Deployment lives in `pam-sim`, which matches
the webhook's own `namespaceSelector`. Creating the injector's
*replacement* pod is itself gated by the *same* webhook, which is
still serving the expired cert (the fresh cert doesn't exist until the
new pod starts — that's the entire point of restarting it). With
`failurePolicy: Fail`, this is a genuine bootstrap circularity: the
fix requires the new pod, the new pod's creation requires the webhook,
the webhook requires the fix. `Ignore` never has this problem, because
a failed webhook call simply lets the new pod through unmutated
instead of blocking it.

**This is the finding worth carrying into the cert-manager
architecture discussion, flagged here and not resolved now, per
instruction**: any durable fix that keeps `failurePolicy: Fail` needs
an explicit admission exception for the injector's own pod (e.g. an
`objectSelector`/label-based carve-out, or excluding the injector's
own Deployment from this webhook's `namespaceSelector` scope some
other way) — "certs stay valid" alone isn't a complete safeguard,
because the one scenario where this matters most (the injector's own
pod needs to restart, possibly *because* something is wrong with its
cert) is exactly the scenario `Fail` can deadlock.

### 2.2 Broke the deadlock — approved, minimal, and timed

Confirmed with the user before acting (this modifies the exact setting
just put in place). Sequence, all timestamps real:

1. `failurePolicy` → `Ignore` at **`2026-08-22T02:11:45Z`** (same
   surgical JSON patch as §1.2 — `caBundle` untouched).
2. The pending ReplicaSet's next scheduled retry was still minutes
   away (standard exponential backoff, now stretched out after ~10
   failed attempts). Rather than wait it out, nudged it directly:
   `kubectl scale replicaset vault-agent-injector-7fddb57dbb --replicas=0`
   then `--replicas=1` — forces an immediate creation attempt instead
   of waiting on the backoff timer. New pod
   `vault-agent-injector-7fddb57dbb-qmt4v` created immediately,
   watched (not fire-and-assumed) until `status.containerStatuses[0].ready
   == true`, confirmed at `02:14:53Z`.
3. `failurePolicy` → `Fail` restored at **`2026-08-22T02:15:25Z`**.
   **Total window with `Ignore` active: 3 minutes 40 seconds.**

### 2.3 Verified the new cert is genuinely fresh, not assumed

New pod's own logs, real issuance evidence:
```
2026-08-22T02:14:22.798Z [INFO]  handler.auto-tls: Generated CA
2026-08-22T02:14:22.899Z [INFO]  handler.certwatcher: Updated certificate bundle received. Updating certs...
```
Live `caBundle` length changed from **1136 → 2272 bytes** — genuinely
different content, not a re-patch of the stale value (expected: each
`-tls-auto` startup generates a fresh random CA, so the new bundle
should differ, not just refresh a timestamp).

### 2.4 Re-ran both throwaway tests — this time completing the original step-4 verification

With `Fail` back in place and the fresh cert live:

- **Vault-annotated test pod** (identical manifest to §1.3): created
  cleanly, `vault-agent-init` container present this time (it wasn't
  before), exited `0`. Went one step further than just checking the
  container list — confirmed the actual token file:
  `/vault/secrets/token` present, 95 bytes, owned `100:999` (matches
  the `agent-run-as-group: "999"` annotation exactly, same fix
  documented in `k8s/README.md`'s Known Gaps item 3). **This is the
  successful-injection proof step 4 of the original plan needed and
  couldn't get before** — now genuinely verified, not assumed.
- **Zero-annotation plain pod**: also created cleanly, reached
  `1/1 Running`. Confirms the namespace-wide block from §1.3 is fully
  lifted, not just the annotated-pod path.

Both throwaway pods deleted immediately after verification — nothing
left running.

### 2.5 Current state

`failurePolicy: Fail` is live, the namespace is unblocked, the
injector is serving a cert issued at `2026-08-22T02:14:22Z`. This is
confirmed working *right now* — it is not a guarantee against the
underlying ~24h-lifetime issue recurring, which is exactly why
cert-manager is still the next real item, not this restart.

## 3. cert-manager — the durable fix (2026-08-22)

Item 1, step 2: replaces the injector's self-managed `-tls-auto` cert
entirely, and builds in the exclusion from §2.1's bootstrap-
circularity finding from the start, not as an afterthought.

### 3.1 External confirmation this is a known upstream gap, not a local misconfiguration

Before building, found **hashicorp/vault-helm#787** — *"Vault agent
injector throws error 'tls: bad certificate' after each 24 hours"* —
same symptom, same ~24h cadence, filed against a single-replica
injector (ruling out the known multi-replica auto-tls race as the
cause), unresolved in the thread. This independently corroborates
last night's live finding (cert issued `2026-08-20T18:20:03Z`, expired
exactly 24h later, never renewed) — the ~24h-then-fails pattern is a
real, externally-documented reliability gap in `-tls-auto`, not
something specific to this cluster.

Also found HashiCorp's own official doc for this exact integration
(*"Vault Agent Injector TLS with cert-manager"*), confirming the
standard architecture used below: self-signed root `Issuer` → CA
`Certificate`/Secret → CA-backed `Issuer` → the injector's leaf
`Certificate`, with `cert-manager.io/inject-ca-from` on the
`MutatingWebhookConfiguration` keeping `caBundle` in sync. Confirmed
independently that the injector's `certwatcher` hot-reloads cert/key
files from disk regardless of source, so cert-manager rotating the
mounted Secret needs no pod restart to take effect.

### 3.2 Memory checkpoint — cleared

cert-manager v1.21.1 (official static bundle, vendored as-is at
`k8s/cert-manager/cert-manager.yaml` except for explicit `resources:`
added to all 3 containers — the upstream bundle ships none by
default, confirmed before editing) installed alone first, as its own
checkpoint. Real numbers: host free memory 390Mi → 207Mi, **swap
usage unchanged** (3.0Gi/4.0Gi both before and after), actual pod RSS
49Mi combined (well under the 192Mi combined request budget set).
Flat swap plus low real usage were the deciding signals — the free-
memory drop read as normal container-runtime bookkeeping overhead,
not real pressure. Cleared to proceed.

### 3.3 Built

- `k8s/vault-injector/03-cert-manager-issuer.yaml` (new): the four-
  resource chain, namespaced to `pam-sim` (not `ClusterIssuer` — no
  cluster-wide need demonstrated, matches this Wave's scoping
  discipline everywhere else). Root CA: 5-year duration (`43800h`,
  matches this project's own existing CA convention,
  `k8s/vault/generate-certs.sh`'s `-days 1825`) — a long-lived root
  whose only job is signing the one leaf cert is normal for this
  pattern; the root never leaves the cluster, so rotating it often
  buys nothing and would mean re-establishing trust everywhere it's
  referenced. Leaf cert (`vault-agent-injector-cert`): `duration:
  2160h` (90 days, cert-manager's own default — no compliance driver
  for shorter), `renewBefore: 720h` (30 days) — written explicitly
  rather than left to cert-manager's implicit 2/3-of-duration
  calculation, since the entire reason this file exists is a *silent*
  renewal-timing failure; the intent is now visible directly in the
  manifest. `dnsNames` copied exactly from the old `-tls-auto-hosts`
  value, confirmed unchanged.

  Applied and verified immediately, not assumed: `kubectl -n pam-sim
  wait --for=condition=Ready` on both certificates succeeded, and
  cert-manager's own status confirms the real issued values —
  `notBefore: 2026-08-22T10:45:02Z`, `notAfter: 2026-11-20T10:45:02Z`
  (exactly 90 days), `renewalTime: 2026-10-21T10:45:02Z` (exactly 30
  days before expiry) — `duration`/`renewBefore` took effect exactly
  as configured, not just as written.

- `k8s/vault-injector/01-deployment.yaml`: `-tls-auto`/`-tls-auto-hosts`
  removed, replaced with `-tls-cert-file=/vault-injector-tls/tls.crt
  -tls-key-file=/vault-injector-tls/tls.key`, new `injector-tls`
  volume mounting the `vault-agent-injector-tls` Secret — deliberately
  a separate mount path from the existing `/vault/tls` (that one
  verifies *Vault's* cert for the injector's own outbound calls; this
  one is what the API server verifies calling *this* webhook — two
  different trust relationships, kept visibly separate).

- `k8s/vault-injector/02-mutatingwebhookconfiguration.yaml`:
  `cert-manager.io/inject-ca-from: pam-sim/vault-agent-injector-cert`
  annotation added. **`objectSelector` built in from the start**, per
  instruction — `matchExpressions: [{key: app, operator: NotIn,
  values: [vault-agent-injector]}]`, excluding the injector's own pod
  from this webhook's rules entirely, structurally closing §2.1's
  bootstrap circularity rather than relying on manual intervention
  again next time.

### 3.4 Applied — sequencing and a real transient window, handled deliberately

Two live objects (the injector's serving cert and the webhook's
trusted `caBundle`) can't be updated atomically — applying the webhook
config first would trust a new CA before the injector serves a
matching cert; applying the Deployment first would have the injector
serve a new cert the webhook doesn't trust yet. Applied the webhook
config and the Deployment back to back, accepting a brief (sub-minute)
mismatch window — the `objectSelector` exclusion means the injector's
own pod recreation is immune to that window regardless, which is
exactly what it's for. Rollout completed cleanly: `deployment
"vault-agent-injector" successfully rolled out`, **zero
`FailedCreate` events** — a real, immediate confirmation the exclusion
works, ahead of the deliberate test below.

New pod confirmed running the new flags (`-tls-cert-file`/
`-tls-key-file`, no `-tls-auto`), its own logs show the mounted cert
loading successfully, and `caBundle` is now `cainjector`-managed
(length changed to a third distinct value, confirming genuinely new
content from the new CA chain, not a stale carryover).

### 3.5 Negative test 1 — the deadlock re-test, for real

Needed a way to hold `caBundle` in a genuinely broken state — first
attempt (a raw `kubectl patch` corrupting it, same technique as §2.2)
got **self-healed by `cainjector` before it could be tested**,
discovered live: a follow-up `kubectl get` showed a real, valid,
differently-shaped bundle already back in place within about two
seconds. Worth noting as its own small positive finding — `cainjector`
actively reconciles `caBundle` on an ongoing basis, not just at
webhook-creation time, which is meaningfully more robust than
`-tls-auto`'s patch-once-at-startup behavior.

To actually hold the broken state long enough to test against it:
scaled `cert-manager-cainjector` to 0 replicas first, *then* corrupted
`caBundle`. Confirmed the corruption genuinely held this time
(functional test: a plain pod creation attempt failed with `unable to
parse bytes as PEM block` — a real, current failure, not simulated).

**With the cert genuinely broken and `failurePolicy: Fail` active,
recreated the injector pod** (`kubectl rollout restart`). Result:
clean, immediate success — `deployment "vault-agent-injector"
successfully rolled out`, and `kubectl get events` showed **zero**
`FailedCreate` events, in direct contrast to §2.1's identical scenario
before the exclusion existed. This is last night's exact deadlock,
faithfully re-created, resolved structurally this time rather than by
manual intervention.

Restored by scaling `cert-manager-cainjector` back to 1 replica —
confirmed it self-healed `caBundle` back to a real, valid value within
a few seconds on its own (no manual restoration needed), and a
follow-up plain pod creation succeeded again, confirming full
recovery.

### 3.6 Negative test 2 — the exclusion is precise, not just present

Confirmed live, twice — once before building (to know the exclusion
was safe to add) and once functionally during the test above:
`kubectl -n pam-sim get pods --show-labels` shows `app:
vault-agent-injector` on exactly one pod, the injector's own. No other
`pam-sim` workload (Grafana, Prometheus, Pushgateway, `vault-0`,
`rotate-password` Jobs) carries that label, so the exclusion can't
accidentally exempt anything else. Directly demonstrated during
negative test 1 as well: while `caBundle` was genuinely broken, a
plain pod *without* that label was still correctly blocked
(`cabundle-probe2`, `unable to parse bytes as PEM block`) at the exact
same time the injector's own pod sailed through — same broken cert,
different outcome, entirely explained by the one label the exclusion
matches on. The boundary is precise in both directions, not just
present.

### 3.7 Final end-to-end check — real injection still works through the whole new chain

Beyond the two required negative tests: re-ran the same throwaway
vault-annotated test pod from §1–2 (mirrors the real `rotate-password`
CronJob's annotations and ServiceAccount, runs `busybox` instead of
the real rotation image). `vault-agent-init` container present,
exited `0`, real token written to `/vault/secrets/token` (95 bytes,
owned `100:999`, matching the injector's `agent-run-as-group`
annotation) — the whole chain (cert-manager cert → `cainjector`-synced
`caBundle` → `objectSelector` exclusion → `failurePolicy: Fail`)
working together for the actual use case, not just the failure paths.

### 3.8 Current state

`failurePolicy: Fail`, `objectSelector` exclusion, and a cert-manager-
issued 90-day cert (renewing automatically at day 60) are all live.
Both negative tests passed against real, held-open failure states, not
simulated ones. This closes out Wave 2 item 1 in full — the interim
loud-failure fix (§1), the incident recovery (§2), and now the durable
fix (§3).

## What's next

Item 1 is done. Next Wave 2 priorities per `wave2-scope-session.md`:
RBAC + NetworkPolicy hardening (item 2), the CronJob schedule decision
(item 3), and the rotation image registry gap (item 4) — none started
this pass.
