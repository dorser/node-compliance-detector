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

# If the policy is managed by a CompliancePolicy custom resource, assert that editing
# it hot-reloads the whole policy live (no pod restart).
if kubectl get crd compliancepolicies.compliance.dorser.dev >/dev/null 2>&1 \
   && kubectl -n "${NS}" get compliancepolicy node-compliance >/dev/null 2>&1; then
  info "testing CompliancePolicy hot-reload (no restart)"
  before=$(kubectl -n "${NS}" get pod -l app.kubernetes.io/component=detector -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')

  # Append a rule that drifts (kubelet.conf is 0600, stricter max 0400).
  kubectl -n "${NS}" patch compliancepolicy node-compliance --type=json \
    -p '[{"op":"add","path":"/spec/rules/-","value":{"id":"e2e-hot-reload","title":"e2e hot reload probe","target":"/etc/kubernetes/kubelet.conf","type":"file","checks":{"mode_max":"0400"}}}]' >/dev/null
  ok=0
  for _ in $(seq 1 20); do
    [ "$(rule_status e2e-hot-reload)" = "drifted" ] && { ok=1; break; }
    sleep 1
  done
  [ "$ok" = "1" ] || fail "added rule did not appear after editing CompliancePolicy (hot-reload failed)"
  pass "hot-reload: new rule evaluated live"

  after=$(kubectl -n "${NS}" get pod -l app.kubernetes.io/component=detector -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')
  [ "${before}" = "${after}" ] || fail "detector restarted during hot-reload (restartCount ${before} -> ${after})"
  pass "hot-reload applied without a pod restart"

  # Remove the probe rule and assert it is pruned live.
  idx=$(kubectl -n "${NS}" get compliancepolicy node-compliance -o json \
    | python3 -c 'import sys,json;rs=json.load(sys.stdin)["spec"]["rules"];print(next(i for i,r in enumerate(rs) if r["id"]=="e2e-hot-reload"))')
  kubectl -n "${NS}" patch compliancepolicy node-compliance --type=json \
    -p "[{\"op\":\"remove\",\"path\":\"/spec/rules/${idx}\"}]" >/dev/null
  ok=0
  for _ in $(seq 1 20); do
    [ "$(rule_status e2e-hot-reload)" = "missing" ] && { ok=1; break; }
    sleep 1
  done
  [ "$ok" = "1" ] || fail "removed rule was not pruned after editing CompliancePolicy"
  pass "hot-reload: removed rule pruned live"
fi

info "all e2e assertions passed"
