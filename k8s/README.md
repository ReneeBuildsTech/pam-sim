# Wave 1: K8s + Vault (Agent Injector) + Prometheus + Grafana

**Corrected 2026-08-22** — this opening previously said "mostly a build
pass... most of this has not been applied to the live cluster," which
was already inaccurate by the time Wave 2 started and is now doubly so.
Real current state: the full Wave 1 stack is live — Vault (`vault-0`,
raft storage, AWS KMS auto-unseal) has been running unsealed for days,
the Agent Injector, Prometheus, Grafana, and Pushgateway are all up, and
the `rotate-password` CronJob has real completed rotation history. Wave
2 (see `WAVE2_BUILD_LOG.md` at the repo root) has since replaced the
injector's self-signed `-tls-auto` cert with a cert-manager-issued one,
hardened RBAC (per-workload `automountServiceAccountToken`, a
right-sized `vault-agent-injector` ClusterRole), and added full
NetworkPolicy coverage (default-deny, scoped per workload) across every
pam-sim workload. The detailed build-log content below documents what
was originally built and why, and is left as-is where still accurate —
treat any remaining "not yet applied" language further down as a Wave 1
snapshot, not current state; `WAVE2_BUILD_LOG.md` is the source of truth
for what's changed since.

## Layout

```
k8s/
├── 00-namespace.yaml              # pam-sim namespace, labeled for the injector's namespaceSelector
├── secrets.env.example            # copy to k8s/secrets.env (gitignored), fill in real values
├── vault/
│   ├── 00-serviceaccount-rbac.yaml    # vault SA + system:auth-delegator binding
│   ├── 01-configmap.yaml              # vault.hcl — raft storage, awskms seal, telemetry
│   ├── 02-statefulset.yaml            # headless + client Services, the StatefulSet itself
│   └── generate-certs.sh              # mints vault-tls cert material (gitignored output)
├── vault-injector/
│   ├── 00-serviceaccount-rbac.yaml    # injector SA + webhook-patch ClusterRole
│   ├── 01-deployment.yaml             # hashicorp/vault-k8s Deployment + Service
│   └── 02-mutatingwebhookconfiguration.yaml
├── vault-provision/                # greenfield IaC — see "Reproducing this from scratch" below
│   ├── 00-init-vault.sh            # NOT chained into provision-all.sh — see below
│   ├── 01-enable-audit.sh
│   ├── 02-enable-kv-engine.sh
│   ├── 03-load-policies.sh
│   ├── 04-setup-kubernetes-auth.sh
│   ├── 05-setup-approle.sh
│   ├── 06-setup-kubernetes-role.sh
│   └── provision-all.sh            # runs 01-06 in order
├── rotation-cronjob/                # rotate_password.py, containerized, K8s-side rotation only
│   ├── Dockerfile
│   ├── requirements.txt
│   └── cronjob.yaml
├── audit/
│   └── audit-policy.yaml           # kubectl exec audit capture — see "Session capture" below
├── prometheus/
│   ├── configmap.yaml
│   ├── deployment.yaml
│   └── pushgateway.yaml
└── grafana/
    ├── deployment.yaml
    ├── datasources.yaml.example
    ├── dashboards-configmap.yaml
    └── dashboard.json

aws/kms-vault-unseal/
└── create-kms-key.sh               # NOT run yet — see "AWS KMS key" below
```

## Vault version pinned

`hashicorp/vault:2.0.4` — verified directly against Docker Hub's registry
API on 2026-08-17 (the date of this build), not guessed or carried over
from prior knowledge. Full tag history pulled at build time showed:

- `1.21.4` (the last 1.x line) pushed 2026-03-05
- `2.0.0` pushed 2026-04-14 — a genuine major version bump, not a routine patch
- `2.0.1` → `2.0.4` following monthly, most recent `2.0.4` pushed 2026-08-04
- `latest` tag resolves to the same digest as `2.0.4`/`2.0` as of this check

**Flag: this is a major version jump, not a patch update.** Every prior
build artifact in this repo (the AppRole commands from the original build,
COMPLIANCE.md, THREAT_MODEL.md) was written against the Vault 1.x line.
This build has no training-data knowledge of Vault 2.0's actual breaking
changes (2.0.0 released after this assistant's knowledge cutoff), so a
follow-up pass fetched the real upstream CHANGELOG (2.0.0 → 2.0.4) directly
from `hashicorp/vault` on GitHub rather than continuing to guess. What that
turned up, concretely:

- **`disable_mlock = true` is required, not just good practice, for 2.0.4**
  (`k8s/vault/01-configmap.yaml`). The exact history: 2.0.0 kept
  `cap_ipc_lock` on the image; 2.0.1 was a breaking change that explicitly
  *added* it back (would have required granting `IPC_LOCK` in this
  StatefulSet's securityContext); 2.0.2 was a breaking change that
  *removed* it again for good and told operators to set `disable_mlock =
  true` instead. 2.0.4 inherits 2.0.2's removal. Already set correctly in
  this build, `SKIP_SETCAP=true` paired with it on the container.
- **`sys/generate-root` is authenticated by default as of 2.0.0** — a real
  behavior change from the classic ceremony (which historically needed no
  pre-existing token; the unseal/recovery key shares themselves were the
  authorization). `enable_unauthenticated_access` in `vault.hcl` can
  restore the old behavior. Not yet confirmed whether the key-share
  ceremony itself still satisfies the new "authenticated" requirement, or
  whether `vault.hcl` needs that config key added — flagged directly in
  `k8s/vault-provision/00-init-vault.sh`'s comment where it's relevant
  (recovering a root token without an existing one in hand).
- **"container will now run as vault user by default"** (2.0.0) — **verified**
  directly against the pinned image (`podman run --rm
  docker.io/hashicorp/vault:2.0.4 id vault`, 2026-08-17): `uid=100(vault)
  gid=1000(vault)`, an exact match with the StatefulSet's `runAsUser: 100`
  / `runAsGroup: 1000`. No mismatch.
- The `seal "awskms"` stanza and its env var names have no breaking-change
  entry anywhere in the 2.0.0–2.0.4 CHANGELOG — real evidence this is
  probably fine, not the same as a live confirmation. Same for raft
  storage generally; the only raft-specific entry in this range
  (`performance_multiplier` validation, 2.0.3) doesn't apply since this
  config doesn't set that key.

Still confirm against a live 2.0.4 instance before the first real
`kubectl apply` — a changelog is a summary, not a substitute for watching
it actually start. If anything above turns out to be a blocker, pinning
back to `1.21.4` is a one-line change in `k8s/vault/02-statefulset.yaml`.

`hashicorp/vault-k8s:1.7.6` (the Agent Injector image) — same live check,
pushed 2026-08-07.

## AWS credentials — same account as grc-access-ai

Reuses the account grc-access-ai's `cert_engine.py` already calls Bedrock
and SNS with (`AWS_REGION=us-east-1`, default profile). Same posture as
that repo's own `k8s/secrets.env.example`: plain K8s Secret, not
IRSA/Pod Identity, because this is a single-node k3s lab, not EKS. Revisit
if this cluster is ever EKS.

## AWS KMS key — not yet created

*Superseded: the key exists and the cluster has auto-unsealed with it since Wave 1 was applied (see the correction at the top of this file).*

`aws/kms-vault-unseal/create-kms-key.sh` writes the `aws kms create-key`
/ `create-alias` calls but **was not run against real AWS this pass**. A
KMS CMK is a real, billed resource with a mandatory 7–30 day deletion
waiting period if it's ever torn down — categorically different from
generating local YAML/HCL, so it's left for you to run deliberately
rather than folded into an unattended chain, consistent with this whole
pass being build-only. Run it yourself when ready, then fill in
`k8s/secrets.env` from its output.

## Root token handling

**No root token was generated this pass** — `vault operator init` only
runs against a live, unsealed listener, and nothing was applied to a
cluster. `k8s/vault-provision/00-init-vault.sh` is the script that will
generate one, whenever this is actually deployed. Its design:

- Deliberately **not** chained into `provision-all.sh` — it must be run
  interactively, by a human watching the terminal, because the root token
  and recovery key shares print exactly once and are never retrievable
  again.
- Nothing in this repo captures, logs, or writes that output to a file —
  not even a gitignored one. The chain of custody is: your terminal, your
  eyes, your password manager. Same rule applies to the recovery key
  shares `vault operator init` also prints (auto-unseal via KMS means no
  routine unseal keys are needed, but recovery keys still exist for
  rekey/DR operations).
- If your terminal session itself is captured somewhere persistent (tmux
  scrollback that's logged, `script(1)`, a recorded screen share), clear
  that too — the script can't control what's watching outside itself.

## Creating the Secrets

Two separate Secrets, pulling different keys out of the same
`k8s/secrets.env` (copied from `secrets.env.example` and filled in) —
don't collapse them into one `--from-env-file`, since `pam-sim-aws`
should hold only AWS material:

```bash
kubectl create secret generic pam-sim-aws -n pam-sim \
  --from-literal=AWS_ACCESS_KEY_ID="$(grep ^AWS_ACCESS_KEY_ID k8s/secrets.env | cut -d= -f2)" \
  --from-literal=AWS_SECRET_ACCESS_KEY="$(grep ^AWS_SECRET_ACCESS_KEY k8s/secrets.env | cut -d= -f2)" \
  --from-literal=AWS_REGION="$(grep ^AWS_REGION k8s/secrets.env | cut -d= -f2)" \
  --from-literal=VAULT_AWSKMS_KEY_ID="$(grep ^VAULT_AWSKMS_KEY_ID k8s/secrets.env | cut -d= -f2)"

kubectl create secret generic pam-sim-app-config -n pam-sim \
  --from-literal=GRAFANA_ADMIN_PASSWORD="$(grep ^GRAFANA_ADMIN_PASSWORD k8s/secrets.env | cut -d= -f2)"

kubectl create secret generic grafana-datasources -n pam-sim \
  --from-file=datasources.yaml=k8s/grafana/datasources.yaml.example
```

Plus the TLS Secret from `k8s/vault/generate-certs.sh`'s own printed
command, and the dashboard ConfigMap:

```bash
kubectl create configmap grafana-dashboards -n pam-sim \
  --from-file=k8s/grafana/dashboard.json
```

## Reproducing this from scratch

```bash
# 1. Namespace + Secrets (see "Creating the Secrets" above)
kubectl apply -f k8s/00-namespace.yaml

# 2. Vault TLS material, then Vault itself
bash k8s/vault/generate-certs.sh
kubectl apply -f k8s/vault/

# 3. Wait for vault-0 to report Running (it'll be NotReady/sealed until
#    KMS auto-unseal completes — check `kubectl logs vault-0 -n pam-sim`
#    for which seal it activated)
kubectl rollout status statefulset/vault -n pam-sim

# 4. Initialize (interactive — see "Root token handling" above)
kubectl port-forward svc/vault 8200:8200 -n pam-sim &
bash k8s/vault-provision/00-init-vault.sh
export VAULT_TOKEN=<the root token you just captured>

# 5. Everything else — audit device, KV engine, policies, K8s auth,
#    AppRole, the K8s-auth role
bash k8s/vault-provision/provision-all.sh

# 6. Agent Injector
kubectl apply -f k8s/vault-injector/

# 7. Rotation CronJob image (build context is the repo root)
docker build -f k8s/rotation-cronjob/Dockerfile -t pam-sim-rotate-password:latest .
kubectl apply -f k8s/rotation-cronjob/

# 8. Prometheus + Grafana
kubectl apply -f k8s/prometheus/
kubectl apply -f k8s/grafana/
```

## Session capture — session_proxy.sh does not translate to K8s

This is a deliberate scope decision, not an oversight: `session_proxy.sh`'s
SSH + `script`-utility keystroke capture has no pod analog (pods don't run
sshd), so it was **not adapted or forced into this wave**.

The replacement, `k8s/audit/audit-policy.yaml`, captures `kubectl exec` /
`attach` / `portforward` events at `RequestResponse` level — who, against
which pod, when. **This is intentionally a lighter capability than the
original tool, not a replacement with equivalent depth.** It records that
a privileged session happened and its full request/response envelope; it
does not record keystrokes or terminal output inside that session. Don't
present this anywhere as parity with `session_proxy.sh` — it isn't one.

**This file alone does nothing** — the K8s API server reads audit policy
from a local file via `--audit-policy-file`, a control-plane flag, not
something `kubectl apply` can set. This is a **shared control-plane
change** — it affects audit logging for the whole cluster, not just the
`pam-sim` namespace, so it needs the same scrutiny as any other node-level
change to a cluster also hosting keycloak-iam-lab and grc-p1.

### Wiring the audit policy into k3s

Verified 2026-08-18 against the primary sources
([k3s hardening guide](https://docs.k3s.io/security/hardening-guide),
[k3s server CLI reference](https://docs.k3s.io/cli/server)) rather than
assumed — k3s has changed config file conventions across versions before,
and the path this repo originally guessed
(`/etc/rancher/k3s/pam-sim-audit-policy.yaml`) turned out to be wrong: the
conventional location for the policy file itself is
`/var/lib/rancher/k3s/server/`, not `/etc/rancher/k3s/` (that path is for
`config.yaml` itself and other node-level config, not the policy content).

**Files written to `rhel10-iam.local` on 2026-08-18** (file creation only —
config is inert until k3s restarts, and the restart has deliberately **not**
been run yet):

- `/var/lib/rancher/k3s/server/logs/` — created `700 root:root`, per the
  hardening guide's explicit setup step (the API server user needs to
  write here; nothing else should read it).
- `/var/lib/rancher/k3s/server/audit-policy.yaml` — deployed copy of this
  file's `rules:` (byte-identical below the comment header). Source of
  truth is still `k8s/audit/audit-policy.yaml` in this repo — edit there
  and redeploy, don't hand-edit the node copy.
- `/etc/rancher/k3s/config.yaml` (didn't exist before this):

  ```yaml
  kube-apiserver-arg:
    - "audit-log-path=/var/lib/rancher/k3s/server/logs/audit.log"
    - "audit-log-maxage=30"
    - "audit-log-maxbackup=10"
    - "audit-log-maxsize=100"
    - "audit-policy-file=/var/lib/rancher/k3s/server/audit-policy.yaml"
  ```

  `kube-apiserver-arg` is a real, documented, repeatable k3s server flag
  (`--kube-apiserver-arg`, "Customized flag for kube-apiserver process");
  the YAML list form above is k3s's standard mapping for repeatable CLI
  flags. Validated with `python3 -c "import yaml; yaml.safe_load(...)"` —
  parses clean.

**To activate** (not yet run):

```bash
sudo systemctl daemon-reload
sudo systemctl restart k3s.service
```

`daemon-reload` only matters if the systemd unit file itself changed
(it hasn't here — only `/etc/rancher/k3s/config.yaml`, which k3s rereads
on its own restart), but it's what the hardening guide documents and it's
harmless either way.

**What the restart actually does to this node**, checked directly against
this host rather than assumed:

- `systemctl show k3s.service` on `rhel10-iam.local` confirms
  `KillMode=process` — systemd signals only the main `k3s` process, not its
  full cgroup. `containerd` and the `containerd-shim` processes supervising
  every running pod's actual containers are **not** killed by this restart;
  this is deliberate k3s design (a single `k3s server` process bundles the
  control plane and, per the CLI docs, "servers also run an agent" — the
  kubelet — in the same binary, but containerd is kept as a separate child
  specifically so pods survive a k3s restart). **Running pods on this
  node — `vault-0`, `vault-agent-injector`, anything from
  keycloak-iam-lab or grc-p1 — are not restarted or interrupted.**
- What *is* unavailable for the restart window: the API server itself
  (`kubectl`, any active watches/leader elections, the vault-agent-injector
  admission webhook, new pod scheduling or CronJob triggers). This host's
  own `journalctl -u k3s` from its last real start (2026-08-17 14:11:17 →
  "k3s is up and running" at 14:11:25) shows **~8 seconds** from process
  start to API-server-ready. A restart (warm state, not a cold/first boot)
  should be similar or faster — but that's this node's own most recent
  data point, not a guarantee.
- Not yet checked: whether any of keycloak-iam-lab's or grc-p1's own
  workloads have active leader-election loops or long-lived watches that
  would log errors (harmless, but noisy) during that ~8s gap. Worth a
  quick look at their pods before actually running the restart, since
  they're out of this repo's own visibility.

Run the restart yourself when ready — this build stopped short of it
deliberately, consistent with treating any control-plane change to a
shared cluster as something to confirm rather than do unattended.

## rotation.log/rotation.hash don't carry over

The host-based build's SHA-256 tamper-evidence trick
(`rotate_password.py`'s `append_tamper_safeguard()`) writes to a local
file that's meant to accumulate and be checked over time. Inside the K8s
CronJob, `PAM_SIM_LOG_FILE=/tmp/rotation.log` is ephemeral — it's gone the
moment the Job's pod is garbage collected, so `rotation.hash` proves
nothing was tampered with *within one run*, but there's no persistent log
across runs to protect. The evidentiary value this had on the host does
not carry over as-is. Vault's own audit log (KV writes to `pam/data/linux/svc-deploy`)
and the `pam_sim_rotation_total` Pushgateway metric are the durable signal
for the K8s target — the local log file is now just a debugging aid for a
single run, not an audit artifact. Not fixed further this wave; flagged so
it isn't mistaken for having the same guarantee the host version had.

## AppRole login failures — not implementable this wave

The Grafana dashboard asked for a panel on this; it's a text panel
explaining the gap instead of a graph. Standard OSS Vault Prometheus
telemetry doesn't expose per-auth-method login failure counts — the
closest-named metric (`vault_audit_log_request_failure`) measures audit
device *write* failures, not authentication failures, and using it would
have been wrong, not just approximate. The real signal is in the Vault
audit log (enabled by `01-enable-audit.sh`, written to container stdout),
correlated for `auth/approle/login` failures — which needs a log pipeline
(Loki + Promtail or similar) that is **not in Wave 1 scope** (Prometheus +
Grafana only). Candidate for Wave 2.

## Unauthenticated Vault metrics endpoint

`unauthenticated_metrics_access = true` (nested under `listener "tcp" {
telemetry { ... } }` in `k8s/vault/01-configmap.yaml` — not the top-level
`telemetry` stanza; see that file's comment for the real startup warning
this originally caused when placed there) lets Prometheus scrape
`/v1/sys/metrics` with no Vault token. That's a deliberate lab tradeoff to
keep `k8s/prometheus/configmap.yaml`'s scrape config simple, not a default
to carry into a real deployment — an unauthenticated endpoint on Vault
itself, even a metrics-only one, is attack surface. Before this goes
anywhere beyond a lab: either restrict scrape access with a
NetworkPolicy limiting who can reach `:8200/v1/sys/metrics`, or switch to
an authenticated scrape (a Prometheus `bearer_token_file` pointed at a
narrowly-scoped Vault token, e.g. via a policy granting only
`sys/metrics` read).

## Grafana panels are unverified against live data

Same posture grc-access-ai's own `k8s/README.md` takes for its dashboard:
seal status (`vault_core_unsealed`) is a long-standing, stable metric this
build has real confidence in. The secret-access-rate panel
(`vault_core_handle_request_count`) is a best-effort guess at what Vault
2.0.4's telemetry actually exposes — confirm against a live
`/v1/sys/metrics?format=prometheus` dump before trusting it. The
rotation-success/failure panel is this build's own instrumentation
(`pam_sim_rotation_total`), so that one's authoritative.

## Deviations from the literal request

- **Root token**: the request asked for the value to be reported back in
  this summary. Since this was a build-only pass with nothing applied to
  a cluster, no `vault operator init` ever ran and no token exists yet —
  there is nothing to report. `00-init-vault.sh` is built so that when you
  do run it for real, you capture the token yourself directly from your
  own terminal, per "Root token handling" above.
- **AWS KMS key**: not created (see "AWS KMS key" above) — the script to
  create it is built and ready, but creating real billed AWS
  infrastructure was treated as outside "build pass only," the same as
  not touching the live cluster.
- **Rotation CronJob, Dockerfile, Pushgateway**: not explicitly
  requested as their own line item, but built anyway — without them,
  the "AppRole role provisioning," "rotation should only do Vault-side
  writes," and "rotation success/failure in Grafana" asks had nothing to
  actually connect to each other. Flagging this as an addition, not a
  silent scope expansion.
- **Ingress**: not added, per the explicit "confirm before adding any
  Ingress" instruction — this wave is port-forward-only. No `.lab`
  hostname decision needed yet as a result.

## Known gaps / decisions needed before the walkthrough

1. `disable_mlock`, the `runAsUser`/`runAsGroup` securityContext, and the
   `seal "awskms"` stanza were all re-checked against the real upstream
   2.0.0–2.0.4 CHANGELOG (see "Vault version pinned" above) — the mlock
   setting is confirmed required, not just good practice, and the
   `runAsUser: 100` / `runAsGroup: 1000` pairing is now **verified**
   directly against the pinned image itself (`id vault` inside
   `docker.io/hashicorp/vault:2.0.4` → `uid=100(vault) gid=1000(vault)` —
   exact match, no mismatch). Still open from that same check: whether
   `vault operator generate-root` needs `enable_unauthenticated_access`
   added to `vault.hcl` now that `sys/generate-root` is authenticated by
   default (2.0.0) — not confirmed against a live instance yet.
2. ~~Confirm `vault-k8s:1.7.6`'s actual CLI flags~~ — **done, 2026-08-18.**
   The injector was applied to the live cluster and crash-looped on the
   first try (`flag provided but not defined: -vault-addr`); the real
   flag is `-vault-address`, and there is no file-path flag for the Vault
   CA cert at all (`-vault-ca-cert=/vault/tls/ca.crt` doesn't exist) —
   only `-vault-cacert-bytes`, which takes inline PEM content. Fixed in
   `k8s/vault-injector/01-deployment.yaml` (container now runs via
   `sh -c` so `$(cat /vault/tls/ca.crt)` can feed the bytes flag);
   `-tls-auto`/`-tls-auto-hosts` were the only two guesses that held up
   unchanged. Pod is `1/1 Running`, and the webhook's `caBundle` is
   confirmed self-patched by the injector (non-empty, ~1100 chars).
3. ~~Confirm the Injector annotations on `k8s/rotation-cronjob/cronjob.yaml`~~
   — **done, 2026-08-18, three bugs deep.** Getting a rotation Job to
   actually complete required fixing three separate, compounding issues
   found by live testing, not by inspection:
   - The webhook's `objectSelector` in
     `k8s/vault-injector/02-mutatingwebhookconfiguration.yaml` matched
     `vault.hashicorp.com/agent-inject` as a **label** — but it's only ever
     set as an **annotation**, and `objectSelector` can only see labels
     (Kubernetes API semantics). It could never match any pod, ever; the
     API server was filtering every admission request out locally before
     the webhook was called at all (confirmed: injector logs showed zero
     requests across two prior test Jobs, despite the pods' annotations
     being correct). Removed the `objectSelector` — the injector's own
     `/mutate` handler already reads the annotation at runtime and no-ops
     without it, same as the official Helm chart's webhook.
   - `vault.hashicorp.com/ca-cert: "/vault/custom/vault-tls/ca.crt"` was
     wrong — `agent-extra-secret` mounts the named Secret's keys directly
     at `/vault/custom` (no per-secret subdirectory). Fixed to
     `/vault/custom/ca.crt`, confirmed against the injected pod's actual
     `volumeMounts`.
   - Even with the token successfully written, the app container got
     `Permission denied` reading it: the injector writes
     `/vault/secrets/token` as `100:1000` (its own default uid/gid), but
     the Dockerfile's `useradd -r -u 1000 rotator` landed on gid `999`,
     not `1000` — no overlap. Fixed with
     `vault.hashicorp.com/agent-run-as-group: "999"` rather than touching
     the image.

   A full rotation Job now completes end-to-end: `[OK] Password rotated
   for svc-deploy`. Also hit and worked around at the time, not a code
   bug: the `pam-sim-rotate-password:latest` image vanished from this
   node's containerd store between test runs — `podman build` +
   `podman save` + `k3s ctr images import` re-seeded it.

   **Wave 2 item 4 (2026-08-22), investigated properly rather than
   assumed fixed by a tag pin**: confirmed live that this node's kubelet
   image GC thresholds are the defaults (85% high / 80% low), and disk
   usage at investigation time was 65% — well under either threshold, so
   standard disk-pressure-triggered image GC structurally cannot fire
   under these conditions. Also tested directly: deleted every Job/pod
   referencing the image (removing all in-cluster references) and
   confirmed it was still present in containerd's store after a real
   2-minute wait — ruling out simple unreferenced-image reclaim as an
   immediate trigger. This means the original vanishing's exact cause is
   still not fully explained (disk usage may have been different then,
   or something else was involved) — worth stating honestly rather than
   retroactively assigning it to a cause that couldn't be reproduced.
   What changed here: the image is now pinned to `:v1` (not `:latest`)
   — this doesn't change GC eligibility by itself (that's based on image
   ID and last-used time, not the tag string) but does prevent a
   different real risk (a stale local image silently persisting under
   `:latest` + `IfNotPresent` after a rebuild without a tag bump). No
   CI/CD path exists in this repo (confirmed — no Jenkinsfile anywhere
   in pam-sim) or is warranted at this scope, so this stays a manual,
   now-documented rebuild step (`k8s/rotation-cronjob/cronjob.yaml`'s own
   comment has the exact 3-command re-seed sequence) rather than a
   registry or pipeline.
4. Decide whether to actually run `aws/kms-vault-unseal/create-kms-key.sh`
   before or during the walkthrough, and who owns the narrower
   KMS-only IAM policy it recommends over reusing the Bedrock/SNS
   credentials wholesale.
5. ~~Decide the CronJob schedule in `k8s/rotation-cronjob/cronjob.yaml`~~
   — **done, 2026-08-22.** `0 3 * * *` is a deliberate decision, not a placeholder; the rationale is in the CronJob's own comment and in `WAVE2_BUILD_LOG.md` section 5.
6. Decide whether wiring the k3s audit policy (a control-plane change
   affecting keycloak-iam-lab and grc-p1 too, not just this namespace) is
   in scope for this walkthrough or a separate, more carefully-timed
   change.
