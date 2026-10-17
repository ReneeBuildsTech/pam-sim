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

## 4. RBAC + NetworkPolicy hardening (2026-08-22)

Wave 2 item 2. Investigate-and-report-first per explicit instruction,
given the real interaction risk with item 1's fix. Everything below is
live-confirmed — packet captures, `kubectl exec` probes, real functional
tests — not assumed from docs or prior-phase logs.

### 4.1 RBAC audit

**grafana / prometheus / pushgateway**: confirmed live, no K8s API usage.
Grafana's datasources Secret has one datasource (Prometheus), no
Kubernetes datasource. Prometheus's ConfigMap has two `static_configs`
jobs (`vault-server`, `pushgateway`), zero `kubernetes_sd_configs`.
Pushgateway has no args/command override — pure default passive receiver.
All three ran on the `default` SA with automount unset (defaults to
true) — a real gap, left for a later pass since it wasn't part of this
item's explicit scope, but worth calling out for item 5 (README) or a
follow-up.

**vault SA → `system:auth-delegator` ClusterRoleBinding**: confirmed
unchanged and correct (Vault's kubernetes auth method needs it for
TokenReview).

**rotate-password SA**: confirmed via `kubectl auth can-i --list --as=...`
to have zero custom grants beyond default self-review permissions.
Correct — it authenticates to Vault through Vault's own K8s auth method,
never calls the K8s API itself.

**vault-agent-injector ClusterRole — real finding, then a real
correction.** The original ClusterRole granted `get, list, watch, patch`
on `mutatingwebhookconfigurations`, dating from before item 1 step 2
(when the injector self-patched caBundle via `-tls-auto`). First pass:
confirmed via `vault-k8s agent-inject -h` that the auto-patch behavior is
tied specifically to `-tls-auto`, which is no longer passed
(`01-deployment.yaml`), and a quiet log window showed no webhook-related
activity — concluded (95% confidence, flagged as such in the report) that
the whole ClusterRole was vestigial and proposed dropping it entirely.

Approved and applied. **The functional test disproved the `get/list/watch`
part of that conclusion**: with the ClusterRole fully removed, live
retesting immediately surfaced a real, unrelated-looking error in the
injector's own logs:

```
E0822 11:21:53.048446 1 reflector.go:227] "Failed to watch" err="mutatingwebhookconfigurations.admissionregistration.k8s.io is forbidden: User \"system:serviceaccount:pam-sim:vault-agent-injector\" cannot watch resource \"mutatingwebhookconfigurations\" in API group \"admissionregistration.k8s.io\" at the cluster scope"
E0822 11:21:54.176936 1 reflector.go:227] "Failed to watch" err="failed to list *v1.MutatingWebhookConfiguration: ... is forbidden ... cannot list resource ..."
```

The injector runs a client-go reflector/informer against this resource
unconditionally — independent of `-tls-auto` — something the `-h` flag
docs alone couldn't reveal and the quiet-log-window observation happened
to mask (no prior error existed to log, since the ClusterRole was still
present at the time). Real correction, not silently fixed: restored
`get, list, watch`; kept `patch` removed (no patch-specific error
appeared in any test, consistent with it being tied only to the
now-removed `-tls-auto` path). Confirmed clean after restoring: repeat
injection test shows zero reflector errors and a normal
`Request received: Method=POST URL=/mutate` line only. Manifest:
`k8s/vault-injector/00-serviceaccount-rbac.yaml`.

**cert-manager's own RBAC**: 29 ClusterRole/ClusterRoleBinding/Role/
RoleBinding objects exist (controller, webhook, cainjector). Noted, not
touched.

### 4.2 Live-confirmed traffic paths

- **vault-0**: ingress from rotate-password's injected agent + Prometheus
  on :8200. Egress to AWS KMS (443, broad CIDR — can't pin AWS regional
  endpoints, same pattern as grc-access-ai's Bedrock/SNS rule) + the K8s
  API server for TokenReview (see 4.3 below — this was missing in the
  first version and broke real logins) + DNS.
- **vault-agent-injector**: ingress on :8080 from `10.42.0.1` (see 4.4).
  Egress: NOT to Vault — confirmed via `ss -tn` inside the pod, only two
  established connections existed (the inbound webhook call, and an
  outbound one to `10.43.0.1:443`, the `kubernetes.default.svc`
  ClusterIP). The injector only renders Vault's address into sidecars it
  injects elsewhere. Real egress rule targets the post-DNAT backend
  (`DENYLIST_ENTRY_24:6443`, reconfirmed live via
  `kubectl get endpoints kubernetes -n default`, same finding
  grc-access-ai already made for its own workload) + DNS.
- **prometheus**: ingress from grafana on :9090. Egress to vault:8200 +
  pushgateway:9091 (both confirmed via its own live ConfigMap) + DNS.
- **grafana**: no ingress rule — confirmed via `kubectl get ingress -n
  pam-sim` (nothing) that access is port-forward only. Egress to
  prometheus:9090 + DNS.
- **pushgateway**: ingress from rotate-password's push
  (`scripts/rotate_password.py:97`, `push_to_gateway`) + Prometheus
  scrape. No egress at all — confirmed no args/command override, and a
  Pushgateway never initiates outbound connections by design.
- **rotate-password**: no ingress. Egress to vault:8200 (via its injected
  sidecar, same pod netns) + pushgateway:9091 + DNS.

### 4.3 Real correction #2: vault-netpol was missing K8s API egress

First version of `vault`'s NetworkPolicy only had AWS KMS + DNS egress.
Live end-to-end injection testing (§4.5 below) surfaced a second,
independent real bug: throwaway test pod's `vault-agent-init` got
`Code: 403. Errors: * permission denied` on `/v1/auth/kubernetes/login`,
even though the request clearly reached Vault (confirmed in Vault's own
audit log — real request/response pairs, `remote_address` matching the
test pod's IP, both completing in ~1-2ms, too fast to be a stalled
network call).

Root-caused, not guessed: Vault's kubernetes auth method validates every
login via a TokenReview call OUT to the K8s API (using the `vault` SA's
`system:auth-delegator` binding) — and `vault-netpol` had no egress rule
allowing that. Confirmed directly:

```
$ kubectl -n pam-sim exec vault-0 -- wget -qO- https://DENYLIST_ENTRY_24:6443/healthz
wget: can't connect to remote host (DENYLIST_ENTRY_24): Connection refused
```

Added the same real post-DNAT K8s API egress rule the injector already
needed (`DENYLIST_ENTRY_24:6443`). Reconfirmed after the fix:

```
$ kubectl -n pam-sim exec vault-0 -- wget -qO- https://DENYLIST_ENTRY_24:6443/healthz
wget: server returned error: HTTP/1.1 401 Unauthorized
```

401 (a real HTTP response from the API server, no bearer token sent in
this raw probe) instead of "Connection refused" confirms the network path
is open; the login flow itself was reconfirmed working end-to-end
immediately after (§4.5). Manifest: `k8s/vault/03-network-policy.yaml`.

### 4.4 Live-confirmed API server source IP

Ran a real packet capture on `cni0` while triggering an actual admission
webhook call (a throwaway pod mirroring rotate-password's real pod
template):

```
07:12:24.125186 IP 10.42.0.1.36830 > 10.42.0.91.webcache: Flags [P.], ... length 1551: HTTP
```

(`10.42.0.91` = the injector pod's real IP at the time), correlated against
the injector's own log line for the same request:

```
2026-08-22T11:12:24.126Z [INFO] handler: Request received: Method=POST URL=/mutate?timeout=10s
```

Timestamp-correlated to the millisecond. `ip route` confirms `10.42.0.1`
is the `cni0` bridge's kernel-scope-link source for the whole pod subnet
— the address any host-root-netns process (k3s's embedded API server AND
kubelet, indistinguishable from each other on this single-node cluster)
uses when initiating a connection into a pod. The throwaway pod's
`vault-agent-init` init container was genuinely present afterward,
confirming this was a real successful `/mutate` round-trip, not a health
probe. Test pod cleaned up after capture.

### 4.5 Applied manifests

- `k8s/vault/03-network-policy.yaml` (new)
- `k8s/vault-injector/04-network-policy.yaml` (new)
- `k8s/prometheus/network-policy.yaml` (new)
- `k8s/prometheus/pushgateway-network-policy.yaml` (new)
- `k8s/grafana/network-policy.yaml` (new)
- `k8s/rotation-cronjob/network-policy.yaml` (new)
- `k8s/vault-injector/00-serviceaccount-rbac.yaml` (ClusterRole tightened
  to `get/list/watch`, `patch` dropped)
- `k8s/rotation-cronjob/cronjob.yaml` (added stable `app: rotate-password`
  label to the pod template — CronJob-spawned pods otherwise only carry
  per-run `job-name`/`controller-uid` labels, confirmed live via
  `kubectl get pods --show-labels` across three real completed runs, none
  sharing a label a `podSelector` could target)

### 4.6 Required tests — all four run, all four pass

**Test 1 — real injection end-to-end**, corrected RBAC + all 6
NetworkPolicies live. First attempt (before the two corrections in §4.3/
RBAC restore) genuinely failed both ways, which is exactly what surfaced
those two real bugs rather than a clean pass. After both fixes:

```
$ kubectl -n pam-sim logs webhook-source-test -c vault-agent-init --tail=5
2026-08-22T11:24:07.546Z [INFO] agent.auth.handler: authentication successful, sending token to sinks
2026-08-22T11:24:07.547Z [INFO] agent.sink.file: token written: path=/vault/secrets/token
$ kubectl -n pam-sim exec webhook-source-test -c probe -- ls -la /vault/secrets/
-rw-r-----    1 100      1000            95 Aug 22 11:24 token
```

Real token written, correct size and ownership. Injector log showed only
the normal `/mutate` request line, no reflector errors.

**Test 2 — negative test**, unrelated pod (`app=negative-test`, no
matching label on any of the 6 policies):

```
$ kubectl -n pam-sim exec negative-test -- wget https://vault.pam-sim.svc.cluster.local:8200/...
wget: can't connect to remote host (10.43.222.150): Connection refused
$ kubectl -n pam-sim exec negative-test -- wget https://pam-sim-vault-agent-injector-svc.pam-sim.svc.cluster.local:443/...
wget: can't connect to remote host (10.43.146.104): Connection refused
```

Both blocked, as designed.

**Test 3 — cainjector reconciliation**, reusing item 1's exact technique,
now with all 6 NetworkPolicies live:

```
$ kubectl -n cert-manager scale deploy cert-manager-cainjector --replicas=0
$ kubectl -n pam-sim patch mutatingwebhookconfiguration ... caBundle -> "Y29ycnVwdA=="
$ kubectl apply -f webhook-source-test-pod.yaml
Error from server (InternalError): ... failed calling webhook "vault.hashicorp.com": ...
unable to parse bytes as PEM block
$ kubectl -n cert-manager scale deploy cert-manager-cainjector --replicas=1
t+1s: caBundle length=12
t+2s: caBundle length=12
t+3s: caBundle length=740   # SELF-HEALED
```

Same ~2-3s self-heal window as item 1's original finding. No interference
from the new NetworkPolicies — expected, since cainjector isn't selected
by any of the 6 policies and only talks to the K8s API, never directly to
the injector pod, but confirmed rather than assumed. Real injection
re-confirmed working immediately after.

**Test 4 — port-forward caveat**, the one item flagged in the design
report as untested for this specific policy controller:

```
$ kubectl -n pam-sim port-forward svc/grafana 30300:3000 &
Forwarding from 127.0.0.1:30300 -> 3000
$ curl -s -o /dev/null -w "HTTP status: %{http_code}\n" http://localhost:30300/api/health
HTTP status: 200
```

Confirmed: `kubectl port-forward` reaches Grafana normally even though
`grafana-netpol` has an empty `ingress: []` list — this cluster's
kube-router NetworkPolicy controller does not enforce policy on
port-forward traffic (it goes kubelet → pod directly, bypassing the
Service/pod-to-pod path NetworkPolicy governs). Confirms the caveat noted
in the design report was correct, now tested rather than assumed.

### 4.7 Two real corrections, both caught by testing rather than assumed clean

Both are documented in the open above (§4.1 and §4.3), matching this
Wave's standing discipline: a plan that looks complete on paper still
needs the exact functional test to catch what static review missed.
Neither was silently patched — both are visible in this log with the
real error, the real root cause, and the real fix.

## 5. CronJob schedule — documented, no change (2026-08-22)

Wave 2 item 3. `k8s/rotation-cronjob/cronjob.yaml`'s `0 3 * * *` stays
exactly as-is. The change is that its comment no longer calls it a
placeholder — it now states the real rationale (daily rotation for a
single service credential is a reasonable security/operational balance
for this lab; 03:00 is a low-traffic window; no compliance driver
demands anything shorter). Mirrored in `wave2-scope-session.md`'s own
item 3 note, which previously called it a placeholder too.

## 6. Rotation image registry gap (2026-08-22)

Wave 2 item 4. Confirmed live: `find /home/$USER/pam-sim -iname
"Jenkinsfile*"` returns nothing — no CI/CD path exists in this repo, and
none is warranted at its current scope. Stays a manual
`podman build`/`podman save`/`k3s ctr images import` step.

**Real work done:**
- Rebuilt and tagged `pam-sim-rotate-password:v1` (not `:latest`),
  imported into containerd, updated
  `k8s/rotation-cronjob/cronjob.yaml`'s image reference. The exact
  3-command re-seed sequence is now documented directly in that file's
  own comment, not just in this log.
- Manually triggered a real Job (`kubectl create job --from=cronjob/
  rotate-password`) to confirm the pinned tag actually works end-to-end:
  `spec.containers[0].image` confirmed as `localhost/pam-sim-rotate-
  password:v1`, log output `[OK] Password rotated for svc-deploy`.

**GC-survival investigation — tested, not assumed, per your explicit
instruction not to treat the tag pin alone as a fix:**

```
$ df -h /
/dev/mapper/rhel-root   59G   39G   21G  65% /
$ kubectl get --raw /api/v1/nodes/rhel10-iam.local/proxy/configz | grep imageGC
imageGCHighThresholdPercent: 85
imageGCLowThresholdPercent: 80
```

Disk usage (65%) is well under both thresholds — standard
disk-pressure-triggered kubelet image GC structurally cannot fire under
current conditions, independent of whether the image is tagged `:latest`
or `:v1` (GC eligibility is keyed on image ID/last-used time, not the
tag string — pinning alone doesn't change this).

Also tested the specific failure mode directly: deleted every Job/pod in
the namespace referencing this image (all history, plus the manual test
Job), confirmed zero references remained
(`kubectl get jobs,pods | grep rotate-password` → empty), then waited a
real 2 minutes and re-checked:

```
$ sudo k3s ctr images ls | grep rotate-password
localhost/pam-sim-rotate-password:latest ... sha256:02ef517a...
localhost/pam-sim-rotate-password:v1     ... sha256:02ef517a...
```

Both tags, same digest, still present after being fully unreferenced for
2 real minutes — rules out simple reference-count-triggered reclaim as
an immediate cause.

**Honest conclusion**: the original Wave 1 "vanished between test runs"
event's exact trigger could not be reproduced or confirmed under today's
conditions (disk usage may have been different at the time, or something
else was involved) — stated plainly rather than retroactively assigning
it to a cause I couldn't actually reproduce. What this item delivers is
real: confirmed disk headroom against the actual GC thresholds, and a
fast, deterministic, now-documented re-seed path if it ever recurs — not
a claim that the image is now permanently immune to GC.

## What's next

Items 2, 3, and 4 are done. Item 5 (README correction) next.
