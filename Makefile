# node-compliance-detector
#
# Common targets:
#   make build test           - build and test the Go code
#   make image                - build the detector container image
#   make gadget-bundle        - pull+export the upstream fsnotify gadget into dist/
#   make image-bundled        - build the image with the gadget bundled (offline)
#   make kind-up deploy       - create a kind cluster and install the Helm chart
#   make demo                 - run the drift scenarios against the kind node
#   make undeploy kind-down   - uninstall the chart and tear down the kind cluster

IMAGE_REPO     ?= ghcr.io/dorser/node-compliance-detector
IMAGE_TAG      ?= latest
IMAGE          ?= $(IMAGE_REPO):$(IMAGE_TAG)
GADGET_IMAGE   ?= ghcr.io/inspektor-gadget/gadget/fsnotify:v0.52.0
KIND_CLUSTER   ?= compliance
NAMESPACE      ?= node-compliance
IG             ?= ig
HELM           ?= helm
RELEASE        ?= node-compliance-detector
CHART          ?= deploy/helm/node-compliance-detector
# Deploy Node Problem Detector (NodeComplianceDrift NodeCondition) alongside the
# detector. Set NPD_ENABLED=false for a detector-only install.
NPD_ENABLED    ?= true
VERSION        ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(VERSION)" -o bin/detector ./cmd/detector

.PHONY: test
test:
	go test ./...

.PHONY: cover
cover:
	go test -coverprofile=coverage.out -covermode=atomic ./...
	go tool cover -func=coverage.out | tail -1
	@echo "HTML report: go tool cover -html=coverage.out"

# Integration tests: real inotify + filesystem + pipeline (build tag 'integration').
# The actor-enrichment test needs root + the bundled gadget archive (make gadget-bundle)
# and skips otherwise; run `sudo -E env PATH=$$PATH make integration` to include it.
.PHONY: integration
integration:
	go test -tags integration -count=1 ./test/integration/...

# End-to-end test on a kind cluster (builds, deploys, induces drift, asserts, tears
# down). REUSE=1 tests an already-deployed detector; KEEP=1 keeps the cluster.
.PHONY: e2e
e2e:
	./hack/e2e.sh

.PHONY: vet
vet:
	go vet ./...

.PHONY: image
image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

# Build the image with the gadget OCI archive bundled in (offline actor enrichment).
.PHONY: image-bundled
image-bundled: gadget-bundle image

# ---- gadget (upstream Inspektor Gadget fsnotify) ----

# Pull the upstream fsnotify gadget and export it to dist/ so the Dockerfile can
# bundle it into the image (lets actor enrichment work offline / without a registry).
.PHONY: gadget-bundle
gadget-bundle:
	mkdir -p dist
	sudo -E $(IG) image pull $(GADGET_IMAGE)
	sudo -E $(IG) image export $(GADGET_IMAGE) dist/fsnotify.tar
	sudo chown $$(id -u):$$(id -g) dist/fsnotify.tar

# ---- kind lifecycle ----

.PHONY: kind-up
kind-up:
	kind create cluster --name $(KIND_CLUSTER) --config deploy/kind-config.yaml

.PHONY: kind-down
kind-down:
	kind delete cluster --name $(KIND_CLUSTER)

.PHONY: kind-load
kind-load: image
	kind load docker-image $(IMAGE) --name $(KIND_CLUSTER)

# Keep the chart's bundled policy in sync with the canonical policy file.
.PHONY: helm-sync-policy
helm-sync-policy:
	cp config/policy/cis-k8s-node.yaml $(CHART)/files/cis-k8s-node.yaml

.PHONY: helm-lint
helm-lint: helm-sync-policy
	$(HELM) lint $(CHART)

# Render the chart to stdout (handy for review / kubectl apply --dry-run).
.PHONY: helm-template
helm-template: helm-sync-policy
	$(HELM) template $(RELEASE) $(CHART) -n $(NAMESPACE) \
		--set image.repository=$(IMAGE_REPO),image.tag=$(IMAGE_TAG) \
		--set gadget.image=$(GADGET_IMAGE) \
		--set npd.enabled=$(NPD_ENABLED)

# Install/upgrade the Helm chart (detector + Node Problem Detector by default). The
# NPD plugin turns the detector's verdict into the NodeComplianceDrift NodeCondition;
# set NPD_ENABLED=false for a detector-only install.
.PHONY: deploy
deploy: kind-load helm-sync-policy
	$(HELM) upgrade --install $(RELEASE) $(CHART) \
		--namespace $(NAMESPACE) --create-namespace \
		--set image.repository=$(IMAGE_REPO),image.tag=$(IMAGE_TAG) \
		--set gadget.image=$(GADGET_IMAGE) \
		--set npd.enabled=$(NPD_ENABLED) \
		--wait --timeout 180s
	kubectl -n $(NAMESPACE) rollout status ds/$(RELEASE) --timeout=120s

# Convenience: ensure Node Problem Detector is enabled on an existing release.
.PHONY: deploy-npd
deploy-npd: helm-sync-policy
	$(HELM) upgrade --install $(RELEASE) $(CHART) \
		--namespace $(NAMESPACE) --create-namespace \
		--reuse-values --set npd.enabled=true \
		--wait --timeout 180s
	kubectl -n $(NAMESPACE) rollout status ds/node-problem-detector --timeout=120s

# Uninstall the Helm release.
.PHONY: undeploy
undeploy:
	$(HELM) uninstall $(RELEASE) --namespace $(NAMESPACE)

# Show the NodeComplianceDrift condition on every node.
.PHONY: node-conditions
node-conditions:
	kubectl get nodes -o json | python3 -c 'import sys,json;[print(n["metadata"]["name"], [(c["type"],c["status"],c.get("message","")) for c in n.get("status",{}).get("conditions",[]) if c["type"]=="NodeComplianceDrift"]) for n in json.load(sys.stdin)["items"]]'

.PHONY: logs
logs:
	kubectl -n $(NAMESPACE) logs -l app.kubernetes.io/name=node-compliance-detector -f

.PHONY: status
status:
	@echo "Port-forwarding :9101; fetching /status ..."
	@kubectl -n $(NAMESPACE) port-forward ds/node-compliance-detector 9101:9101 >/dev/null 2>&1 & \
	PF=$$!; sleep 2; curl -s localhost:9101/status; echo; kill $$PF 2>/dev/null

.PHONY: demo
demo:
	./hack/demo.sh $(KIND_CLUSTER)

.PHONY: clean
clean:
	rm -rf bin
