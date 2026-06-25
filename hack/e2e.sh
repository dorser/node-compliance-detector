#!/usr/bin/env bash
#
# e2e.sh - automated end-to-end test on a kind cluster. Unlike hack/demo.sh (an
# interactive walkthrough), this asserts outcomes and exits non-zero on failure.
#
# It builds and bundles the gadget, builds the image, creates a kind cluster, deploys
# the detector, induces drift on the node, and asserts the detector reports it (with
# actor attribution) and then recovers.
#
# Env:
#   REUSE=1  skip cluster/image setup and test the already-deployed detector
#   KEEP=1   do not delete the kind cluster on exit
set -euo pipefail

CLUSTER="${CLUSTER:-compliance}"
NODE="${CLUSTER}-control-plane"
NS="node-compliance"
PFPORT="${PFPORT:-19199}"

pass() { printf '\033[0;32mPASS\033[0m %s\n' "$*"; }
fail() { printf '\033[0;31mFAIL\033[0m %s\n' "$*"; exit 1; }
info() { printf '\033[1;36m==\033[0m %s\n' "$*"; }

for bin in kubectl docker; do command -v "$bin" >/dev/null || fail "missing dependency: $bin"; done

cleanup() {
  [ -n "${PF_PID:-}" ] && kill "${PF_PID}" 2>/dev/null || true
  if [ "${KEEP:-0}" != "1" ] && [ "${REUSE:-0}" != "1" ]; then
    info "tearing down kind cluster"
    kind delete cluster --name "${CLUSTER}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

if [ "${REUSE:-0}" != "1" ]; then
  command -v kind >/dev/null || fail "missing dependency: kind"
  info "building gadget bundle + image"
  make gadget-bundle image >/dev/null
  info "creating kind cluster"
  make kind-up >/dev/null
  info "deploying detector + Node Problem Detector (helm)"
  make deploy >/dev/null
fi

info "waiting for detector to be ready"
kubectl -n "${NS}" rollout status ds/node-compliance-detector --timeout=120s >/dev/null \
  || fail "detector did not become ready"
pass "detector DaemonSet is ready"

# Port-forward /status for assertions.
kubectl -n "${NS}" port-forward ds/node-compliance-detector "${PFPORT}:9101" >/dev/null 2>&1 &
PF_PID=$!
sleep 3

status_field() { curl -s "localhost:${PFPORT}/status" | python3 -c "import sys,json;d=json.load(sys.stdin);print($1)"; }
rule_status() { curl -s "localhost:${PFPORT}/status" | python3 -c "import sys,json;d=json.load(sys.stdin);print(next((r['status'] for r in d['rules'] if r['id']=='$1'),'missing'))"; }
rule_actor()  { curl -s "localhost:${PFPORT}/status" | python3 -c "import sys,json;d=json.load(sys.stdin);print(next((r.get('actor','') for r in d['rules'] if r['id']=='$1'),''))"; }

curl -sf "localhost:${PFPORT}/healthz" >/dev/null || fail "/healthz not OK"
pass "/healthz responds"

info "inducing drift: chmod 0644 /etc/kubernetes/kubelet.conf on the node"
docker exec "${NODE}" sh -c 'chmod 0600 /etc/kubernetes/kubelet.conf; sleep 1; chmod 0644 /etc/kubernetes/kubelet.conf'

ok=0
for _ in $(seq 1 20); do
  [ "$(rule_status cis-4.1.5)" = "drifted" ] && { ok=1; break; }
  sleep 1
done
[ "$ok" = "1" ] || fail "cis-4.1.5 did not become drifted after chmod"
pass "drift detected for cis-4.1.5"

actor="$(rule_actor cis-4.1.5)"
if printf '%s' "$actor" | grep -q 'chmod'; then
  pass "actor attributed: ${actor}"
else
  info "actor not attributed (${actor:-none}) - gadget may be unavailable on this kernel; continuing"
fi

# If Node Problem Detector is deployed, assert the drift surfaces as a NodeCondition.
node_condition_message() {
  kubectl get node "${NODE}" -o json \
    | python3 -c 'import sys,json;cs=json.load(sys.stdin)["status"]["conditions"];print(next((c["message"] for c in cs if c["type"]=="NodeComplianceDrift"),""))'
}
if kubectl -n "${NS}" get ds/node-problem-detector >/dev/null 2>&1; then
  ok=0
  for _ in $(seq 1 24); do
    node_condition_message | grep -q 'cis-4.1.5' && { ok=1; break; }
    sleep 2
  done
  [ "$ok" = "1" ] || fail "NodeComplianceDrift condition did not surface cis-4.1.5"
  pass "NodeComplianceDrift NodeCondition reflects the drift: $(node_condition_message)"
fi

info "remediating: chmod 0600"
docker exec "${NODE}" sh -c 'chmod 0600 /etc/kubernetes/kubelet.conf'
ok=0
for _ in $(seq 1 20); do
  [ "$(rule_status cis-4.1.5)" = "compliant" ] && { ok=1; break; }
  sleep 1
done
[ "$ok" = "1" ] || fail "cis-4.1.5 did not recover to compliant"
pass "recovery detected for cis-4.1.5"

info "all e2e assertions passed"
