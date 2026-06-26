# node-compliance-detector

Continuously detect **Kubernetes node policy drift** by watching the files that define
node compliance and re-evaluating them, in real time, against a declarative policy.

The premise: a large part of node compliance is a function of **files on the node** —
their presence, permissions, ownership, and content. When one of those files changes,
this detector re-checks it against the policy and reports whether the node still
matches what it was built to be, and **who changed it**.

This is the *signal-producer* half of a Kubernetes-native control loop presented at
KubeCon: produce a bounded node-local **drift signal** that downstream components
(Node Problem Detector → Node Readiness Controller → Descheduler) can act on, while
formal assessment stays in dedicated scanners (kube-bench, OpenSCAP, Trivy,
Kubescape). It is **not** a compliance scanner and **not** a real-time enforcer.

## How it works

A single privileged DaemonSet runs one Go binary per node:

```
        compliance policy (CIS-derived YAML, via ConfigMap)
                              │
   ┌──────────────────────────────────────────────────────────────┐
   │  node-compliance-detector (one DaemonSet pod per node)         │
   │                                                                │
   │   inotify watches ──┐                                          │
   │   on policy targets │  file changes                            │
   │                     ▼                                          │
   │            embedded Inspektor Gadget  ── actor (who) ──┐       │
   │            upstream fsnotify gadget                    ▼       │
   │   change ───────────────────────────────►  evaluation engine  │
   │                                              (exists / mode /  │
   │                                               owner / sha256 / │
   │                                               content-key /    │
   │                                               dir-allowlist)   │
   │                                                     │ verdict  │
   │                                                     ▼          │
   │            structured JSON logs  •  /metrics  •  /status       │
   │                                       •  status file (for NPD)  │
   └──────────────────────────────────────────────────────────────┘
                             │
            Node Problem Detector → NodeComplianceDrift NodeCondition + Events
                → Node Readiness Controller (taint)        [future]
                     → Descheduler (safe eviction)         [future]
```

1. **Watch** — the detector establishes inotify watches on the policy's targets:
   existing **files are watched directly** (no parent-directory watch, so a busy parent
   can't overwhelm it); directories are watched for their children. This is the
   authoritative change trigger and what makes the kernel fsnotify subsystem fire.
2. **Attribute** — an **embedded upstream Inspektor Gadget** fsnotify gadget observes
   those firings and reports the **actor** (the process that changed the file:
   comm/pid/uid). The gadget reports the inotify watch descriptor (`i_wd`) and filename,
   which the detector maps back to a path via the watcher's `wd`→path table; the gadget
   is told the watcher's *tracer group* so it reports only this instance's events.
   Events are delivered in-process via a datasource callback — no sidecar, no gRPC.
3. **Evaluate** — on each change the engine re-probes the file and checks it against the
   matched rule.
4. **Report** — the verdict is emitted as structured JSON logs, Prometheus metrics, and
   a JSON `/status` snapshot, and (optionally) written to a host **status file** that
   Node Problem Detector reads to publish a `NodeComplianceDrift` NodeCondition. The
   detector is **read-only** with respect to monitored files (the status file lives in
   the detector's own storage, not on a watched path).

## Policy

Policy is declarative YAML (`config/policy/cis-k8s-node.yaml`), delivered as a
hot-reloadable `CompliancePolicy` custom resource (default) or a ConfigMap.
Each rule targets a file or directory and asserts only what it declares:

```yaml
rules:
  - id: cis-4.1.9
    title: "kubelet config.yaml permissions 600, root:root"
    target: /var/lib/kubelet/config.yaml
    type: file                 # file | dir
    checks:
      exists: true
      mode_max: "0600"         # compliant if perm bits are a subset (600 or stricter)
      owner: root
      group: root
      content_hash: baseline   # capture at startup; alert on any change (or pin a sha256)

  - id: cis-4.2.4-readonly-port
    title: "kubelet readOnlyPort is 0"
    target: /var/lib/kubelet/config.yaml
    checks:
      content_match:           # semantic key check on YAML/JSON content
        - path: readOnlyPort
          equals: 0

  - id: drift-static-manifests
    title: "no unexpected static pod manifests"
    target: /etc/kubernetes/manifests/
    type: dir
    checks:
      allowed_children: [kube-apiserver.yaml, kube-controller-manager.yaml, kube-scheduler.yaml, etcd.yaml]
```

Supported checks: `exists`, `optional` (skip checks when the file is absent rather than
flagging it — for "if present, perms must be…" controls), `mode_max`, `owner`/`group`,
`content_hash` (pinned hex or `baseline`), `content_match` (dotted YAML/JSON key
equals), and `allowed_children` (directory allow-list).

### Where the policy lives: CompliancePolicy CRD (hot-reload) or ConfigMap

By default the policy is a **`CompliancePolicy` custom resource** (`compliance.dorser.dev/v1alpha1`)
that the detector watches with a scoped, read-only informer. Editing it **hot-reloads the
whole policy live** — the detector reconciles its inotify watches and re-evaluates *every*
rule, with no pod restart:

```bash
kubectl -n node-compliance edit compliancepolicy node-compliance   # add/remove/retune rules
kubectl -n node-compliance get cpol                                # STANDARD / VERSION columns
```

The CRD carries an OpenAPI schema, so the API server rejects malformed policies at apply
time (e.g. a relative `target` or an unknown `type`) — validation the detector also runs.
The same `config/policy/cis-k8s-node.yaml` document is rendered into the CR's `spec`.

For an API-decoupled deployment, set `--set policy.source=configmap` to deliver the policy
as a ConfigMap instead (loaded once at startup; no live reload, and the detector needs no
API access). The detector binary selects the source with `--policy-source=crd|file`.


## Quickstart (kind)

Prerequisites: `docker`, `kind`, `kubectl`, `helm`, `go`, and `ig` (to pull/export the
gadget). kind shares the host kernel, so raise the host inotify limits first (a
[known kind issue](https://kind.sigs.k8s.io/docs/user/known-issues/)):

```bash
sudo sysctl -w fs.inotify.max_user_instances=8192 fs.inotify.max_user_watches=524288
```

```bash
# 1. Bundle the upstream fsnotify gadget into the detector image, so actor attribution
#    works offline (no registry pull needed on the node).
make gadget-bundle        # pulls + exports dist/fsnotify.tar
make image-bundled        # detector image with the gadget bundled in

# 2. Create the cluster and install the Helm chart (detector + Node Problem Detector).
#    `make deploy` builds + loads the image, then runs `helm upgrade --install`.
make kind-up
make deploy

# 3. Watch it work
make logs            # structured drift logs
make status          # JSON /status snapshot (via port-forward)
make demo            # scripted drift scenarios + remediation
make node-conditions # shows the NodeComplianceDrift condition on each node
```

The chart lives in `deploy/helm/node-compliance-detector` and is the only supported way
to deploy. `make deploy` is a thin wrapper around Helm; you can also install it directly:

```bash
helm upgrade --install node-compliance-detector deploy/helm/node-compliance-detector \
  --namespace node-compliance --create-namespace \
  --set image.repository=ghcr.io/dorser/node-compliance-detector,image.tag=latest
```

Node Problem Detector is deployed by default (`npd.enabled=true`); set
`--set npd.enabled=false` (or `make deploy NPD_ENABLED=false`) to run the detector
standalone. Uninstall with `make undeploy` (`helm uninstall`).

To run **detection-only** (no actor attribution), set `--set detector.enrichActor=false`
and skip the gadget build. To override the compliance policy with your own, pass
`--set-file policy=my-policy.yaml`. The gadget is loaded from the bundled OCI archive by
default; if it is absent the detector **fails closed** (enrichment is disabled rather
than pulling unverified eBPF). To pull from a registry instead, set
`--set gadget.allowRegistryPull=true` (the pull keeps cosign signature verification on)
and ensure the node can reach the gadget image.


## Outputs

- **Logs** (`stdout`, JSON): one event per evaluation; new drift at `WARN`, recovery and
  steady state at `INFO`, with `rule_id`, `status`, `findings`, `actor`, `sha256`.
- **`/metrics`** (Prometheus): `node_compliance_node_compliant`,
  `node_compliance_rule_compliant{rule_id}`, `node_compliance_drift_events_total{rule_id}`,
  `node_compliance_evaluations_total{trigger}`, `node_compliance_inotify_overflows_total`.
- **`/status`** (JSON): node verdict plus per-rule status, findings, and last actor.
- **`/healthz`, `/readyz`**: liveness/readiness.
- **`NodeComplianceDrift` NodeCondition** (via Node Problem Detector): see below.

## Node Problem Detector integration

This is the bridge from a node-local signal to Kubernetes-native control loops. With
`--status-file` set, the detector writes its current verdict to a host file
(`/var/lib/node-compliance/status`) whenever it changes. A **Node Problem Detector**
DaemonSet (deployed by the chart's NPD templates) runs a **custom plugin monitor**: a
tiny script reads that file and exits 0 (compliant) or 1 (drift), and NPD turns that
into the `NodeComplianceDrift` **NodeCondition** (plus Events). The condition's message
lists the drifted rule IDs and is kept current as drift comes and goes.

```
$ kubectl get node <node> -o json | jq '.status.conditions[] | select(.type=="NodeComplianceDrift")'
{ "type": "NodeComplianceDrift", "status": "True", "reason": "NodeComplianceDrift",
  "message": "compliance drift: cis-4.1.5,cis-4.2.4-readonly-port" }
```

The detector stays the signal producer; NPD is only the transport. Downstream, **Node
Readiness Controller** can translate `NodeComplianceDrift=True` into a scheduling taint
and **Descheduler** can move workloads off — both left as documented next steps.

## The upstream fsnotify gadget & kernel compatibility

The detector embeds the **upstream Inspektor Gadget fsnotify gadget**
(`ghcr.io/inspektor-gadget/gadget/fsnotify`). That gadget probes several kernel
functions, including the legacy `inotify_handle_event` (Linux < 5.11) which is absent on
modern kernels. Upstream handles this with a **WASM `gadgetPreStart` hook** that checks
`kallsyms` and disables the inapplicable probes. The embedded runtime here does not load
the WASM operator, so the detector reimplements that probe-selection logic as a small Go
operator (`newProbeConfigOperator`) — the same approach the Tivan platform's FIM
collector uses. With it, the upstream gadget attaches on modern kernels (validated on
6.17).

Event→path correlation follows the same Tivan model: the gadget reports the inotify
watch descriptor (`i_wd`) and filename, not a usable inode, so the detector watches with
**raw inotify**, keeps a `wd`→path table, and passes the inotify instance's *tracer
group* to the gadget so it reports only this instance's events.

If the gadget cannot start (no eBPF privileges, unsupported kernel, image unreachable),
the detector logs a warning and continues with **inotify-only** detection — drift is
still detected, just without actor attribution.

## Design notes

- **Read-only on monitored files.** The detector never writes to the files it watches —
  host mounts are read-only — so it can neither cause drift itself nor trigger its own
  watches. Its only writes (the optional NPD status file) go to its own storage.
- **inotify across the bind mount.** Marks are inode-based, so modifications made on the
  host fire the detector's watches even though it reads via a read-only bind mount.
- **Single privileged DaemonSet.** Embedding Inspektor Gadget as a library keeps the
  kernel-event source in-process next to the evaluation engine — no second daemon, no
  network hop.

## Robustness & abuse resistance

A process with write access to a watched path could try to overwhelm the detector or
hide a real change in noise. Mitigations:

- **Precise per-file watching.** File targets are watched **directly**, not via their
  parent directory, so churn on unrelated siblings in a busy directory generates no
  work. Absent files are picked up by the periodic reconcile/rescan (or instantly if
  they appear inside a watched directory target).
- **Bounded evaluation.** Events are debounced per target, so a storm collapses into at
  most one re-evaluation per window — an attacker cannot drive unbounded hashing. A
  `--debounce-max` cap guarantees an emit even under a *continuous* flood, so detection
  cannot be starved indefinitely.
- **Overflow → rescan.** An `IN_Q_OVERFLOW` (the kernel dropped inotify events) triggers
  a full rescan and increments `node_compliance_inotify_overflows_total`, so a flood
  cannot mask a real change by overflowing the queue.
- **Resource caps.** Files larger than 50 MiB are flagged rather than hashed;
  directories with more than 10k entries are flagged rather than scanned in full; the
  actor cache is size-bounded.
- **Periodic rescan backstop** (`--rescan-interval`, default 5m) re-evaluates every rule
  and reconciles watches, catching anything missed by dropped/starved events or by
  downtime. The DaemonSet also sets a CPU limit, bounding blast radius on the node.

Note these paths are root-owned, so a flooding attacker is typically already root on the
node (where they could disable the detector outright) — this is defense-in-depth, with
the priority on the **evasion** (overflow/starvation) angle rather than resource DoS.

## Configuration

| Flag | Default | Description |
|------|---------|-------------|
| `--policy-source` | `file` | `crd` (watch the CompliancePolicy CR, hot-reloaded) or `file` |
| `--policy` | `/etc/node-compliance/policy.yaml` | Policy YAML path (`--policy-source=file`) |
| `--policy-name` | `node-compliance` | CompliancePolicy name to watch (`--policy-source=crd`) |
| `--policy-namespace` | `$POD_NAMESPACE` | CompliancePolicy namespace (`--policy-source=crd`) |
| `--metrics-addr` | `:9101` | HTTP address for metrics/status/health |
| `--status-file` | `""` | If set, write the node verdict here for Node Problem Detector |
| `--enrich-actor` | `true` | Embed the fsnotify gadget for actor attribution |
| `--fsnotify-gadget-image` | `ghcr.io/inspektor-gadget/gadget/fsnotify:v0.52.0` | Gadget OCI image |
| `--gadget-archive` | `/usr/local/share/node-compliance/fsnotify.tar` | Bundled gadget OCI tar; used instead of a registry pull when present |
| `--allow-gadget-registry-pull` | `false` | If the bundled archive is absent, pull the gadget from a registry (signature-verified) instead of failing closed |
| `--debounce` | `200ms` | Coalesce rapid changes to a target |
| `--debounce-max` | `2s` | Force an emit within this long even under a continuous event stream |
| `--rescan-interval` | `5m` | Periodic full re-evaluation + watch reconcile (0 disables) |
| `--log-format` | `json` | `json` or `text` |

`NODE_NAME` (env, via downward API) labels logs with the node name.

### Helm values

The chart (`deploy/helm/node-compliance-detector`) exposes these common values; see
`values.yaml` for the full set.

| Value | Default | Description |
|-------|---------|-------------|
| `image.repository` / `image.tag` | `ghcr.io/dorser/node-compliance-detector` / `latest` | Detector image |
| `detector.enrichActor` | `true` | Actor attribution via the embedded gadget (`false` = detection-only) |
| `detector.logFormat` | `json` | `json` or `text` |
| `detector.statusFile` | `/var/lib/node-compliance/status` | Host path for the NPD status file |
| `detector.hostMounts` | `/etc/kubernetes`, `/var/lib/kubelet`, `/etc/systemd` | Read-only host trees mounted for monitored files |
| `detector.resources` / `detector.securityContext` | see `values.yaml` | Detector container resources / security context |
| `gadget.image` | `ghcr.io/inspektor-gadget/gadget/fsnotify:v0.52.0` | fsnotify gadget OCI image |
| `gadget.archive` | `/usr/local/share/node-compliance/fsnotify.tar` | Bundled gadget tar (`""` = no archive) |
| `gadget.allowRegistryPull` | `false` | If the archive is absent, pull (signature-verified) instead of failing closed |
| `policy.source` | `crd` | `crd` (hot-reloadable CompliancePolicy CR) or `configmap` |
| `policy.name` | `node-compliance` | CompliancePolicy resource name (crd source) |
| `policy.document` | `null` | Inline policy YAML; `null` uses the chart's bundled CIS policy (override with `--set-file policy.document=…`) |
| `npd.enabled` | `true` | Deploy Node Problem Detector + the `NodeComplianceDrift` plugin monitor |
| `npd.invokeInterval` | `15s` | How often NPD re-reads the status file |
| `npd.conditionType` | `NodeComplianceDrift` | NodeCondition type published for drift |
| `networkPolicy.enabled` | `false` | Restrict who can reach the `:9101` metrics/status port (see `values.yaml`) |


## Repository layout

```
cmd/detector/              entrypoint + flags
internal/policy/           policy schema, loader, validation
internal/engine/           file-state probing, hashing, rule evaluation
internal/watcher/          raw-inotify watch layer (wd->path, tracer group)
internal/ig/               embedded upstream fsnotify gadget enricher
internal/state/            in-memory compliance state + aggregation
internal/report/           JSON logs, Prometheus metrics, HTTP server
internal/npd/              node status file sink for Node Problem Detector
internal/crd/              CompliancePolicy CRD types + dynamic informer (hot-reload)
config/policy/             canonical CIS node policy
deploy/helm/               Helm chart (detector + Node Problem Detector)
deploy/kind-config.yaml    kind cluster config
test/integration/          build-tagged integration tests
hack/demo.sh               interactive drift demo
hack/e2e.sh                assertive kind end-to-end test
```

## Testing

Three tiers:

- **Unit** (`make test`) — per-package tests; `make cover` for coverage. Fast and
  hermetic; the eBPF runtime is excluded (it needs a kernel).
- **Integration** (`make integration`, build tag `integration`,
  `test/integration/`) — drives the real pipeline (raw inotify + filesystem + engine +
  reporter) end to end: `TestPipelineDriftAndRecovery` asserts baseline → permission /
  content / directory drift → recovery with metrics. `TestActorEnrichment` embeds the
  real gadget and asserts a `chmod` is attributed to its process; it needs root + the
  bundled gadget archive and skips otherwise (`sudo -E env PATH=$PATH make integration`).
- **End-to-end** (`make e2e`, `hack/e2e.sh`) — builds, deploys to a kind cluster,
  induces drift on the node, and asserts the detector reports it (with actor
  attribution) and recovers. `REUSE=1` tests an already-deployed detector; `KEEP=1`
  keeps the cluster.

## Status & future work

Implemented: policy engine, raw-inotify watch layer, embedded **upstream** fsnotify
gadget for actor attribution (with a Go probe-selection operator for modern kernels and
tracer-group/`i_wd` correlation), **offline gadget bundling**, logs/metrics/status,
**Node Problem Detector integration** (drift published as the `NodeComplianceDrift`
NodeCondition + Events), kind deployment, demo, and unit/integration/e2e tests —
validated end-to-end on a kind node (kernel 6.17): real node files monitored, live
changes detected with actor attribution and surfaced as a NodeCondition, fully offline.

Deferred / next steps:
- **Node Readiness Controller + Descheduler** — translate `NodeComplianceDrift=True`
  into a scheduling taint and move workloads off safely (the NodeCondition is in place).
- **Persistent baselines** — store content baselines in the detector's own storage (not
  on monitored files) so restarts don't re-anchor.
- **Tighter security context** — replace `privileged: true` with the minimal capability
  set (BPF, PERFMON, SYS_ADMIN, SYS_RESOURCE).
