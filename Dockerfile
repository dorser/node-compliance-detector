# syntax=docker/dockerfile:1

# ---- build stage ----
# The module pins a recent Go toolchain (via the go/toolchain directives); GOTOOLCHAIN
# defaults to auto so the exact patch is fetched if the base image is older.
FROM golang:1.25-bookworm AS build
WORKDIR /src

# Cache module downloads (the embedded Inspektor Gadget tree is large).
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Fully static binary so it runs on a distroless base.
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/detector ./cmd/detector

# ---- runtime stage ----
# distroless/static ships CA certificates (needed to pull the gadget image from a
# registry over TLS) and nothing else. The detector runs privileged for eBPF.
FROM gcr.io/distroless/static-debian12:latest

COPY --from=build /out/detector /usr/local/bin/detector
# Bake the default policy; a ConfigMap mount at /etc/node-compliance overrides it.
COPY config/policy/cis-k8s-node.yaml /etc/node-compliance/policy.yaml
# Bundle the gadget OCI archive if present (populate dist/ with `make gadget-bundle`).
# When present, the detector loads the gadget from here instead of pulling a registry,
# which lets actor enrichment work offline / without registry access.
COPY dist/ /usr/local/share/node-compliance/

ENTRYPOINT ["/usr/local/bin/detector"]
