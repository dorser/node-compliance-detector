#!/usr/bin/env bash
#
# demo.sh - drive node compliance drift scenarios against the kind control-plane node
# and show the detector reacting. Run after `make kind-up deploy`.
#
# Each scenario mutates a real node file (via `docker exec` into the kind node) and
# then prints the detector's reaction from its /status endpoint and logs.
set -euo pipefail

CLUSTER="${1:-compliance}"
NODE="${CLUSTER}-control-plane"
NS="node-compliance"

say()  { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
note() { printf '\033[0;33m%s\033[0m\n' "$*"; }

node_exec() { docker exec "${NODE}" sh -c "$*"; }

status() {
  # The detector image is distroless (no shell/wget), so reach /status via a
  # short-lived port-forward.
  kubectl -n "${NS}" port-forward ds/node-compliance-detector 9101:9101 >/dev/null 2>&1 &
  local pf=$!
  sleep 2
  curl -s localhost:9101/status | python3 -m json.tool 2>/dev/null || true
  kill "${pf}" 2>/dev/null || true
}

drift_logs() {
  kubectl -n "${NS}" logs -l app.kubernetes.io/name=node-compliance-detector --tail=40 \
    | grep -E 'drift detected|compliance restored|status changed' || true
}

require() { command -v "$1" >/dev/null || { echo "missing dependency: $1" >&2; exit 1; }; }
require docker; require kubectl

say "Baseline compliance state"
status

say "Scenario 1: loosen kubelet config.yaml permissions (chmod 0644)"
note "cis-4.1.9 expects mode <= 0600"
node_exec "chmod 0644 /var/lib/kubelet/config.yaml"
sleep 3; drift_logs

say "Scenario 2: change a kubelet runtime setting (readOnlyPort)"
note "cis-4.2.4 expects readOnlyPort: 0; content_hash baseline also trips"
node_exec "sed -i 's/^readOnlyPort:.*/readOnlyPort: 10250/' /var/lib/kubelet/config.yaml || echo 'readOnlyPort: 10250' >> /var/lib/kubelet/config.yaml"
sleep 3; drift_logs

say "Scenario 3: drop an unexpected static pod manifest"
note "drift-static-manifests allows only the known control-plane manifests"
node_exec "printf 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: rogue\n' > /etc/kubernetes/manifests/rogue.yaml"
sleep 3; drift_logs

say "Current status (drifted, with actor attribution)"
status

say "Remediation: revert all three changes"
node_exec "chmod 0600 /var/lib/kubelet/config.yaml"
node_exec "sed -i 's/^readOnlyPort:.*/readOnlyPort: 0/' /var/lib/kubelet/config.yaml"
node_exec "rm -f /etc/kubernetes/manifests/rogue.yaml"
sleep 3
say "Status after remediation (back to compliant)"
status
drift_logs

note "Done. Tip: 'kubectl -n ${NS} logs -l app.kubernetes.io/name=node-compliance-detector -f' to watch live."
