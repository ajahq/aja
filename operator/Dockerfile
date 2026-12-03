# Build from the root of the repository: docker build -f operator/Dockerfile .
# The build stage runs on the build host (BUILDPLATFORM) and cross-compiles for the target
# (TARGETARCH), so a multi-platform build needs no emulation.
# golang:1.26 pinned to the manifest digest of the image present locally on 2026-10-31.
FROM --platform=$BUILDPLATFORM golang:1.26@sha256:c141012f2b79382f9cb7438104ae0cd324cc548c1a605f393ef7402b87a1bd8b AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY operator ./operator
# An empty TARGETARCH (a builder that does not set it) builds for the build host.
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags=-s -o /aja-operator ./operator/cmd/aja-operator

# distroless static:nonroot, pinned to the multi-arch index digest read from
# gcr.io on 2026-11-13. Bump deliberately (and rebuild) to take base updates.
FROM gcr.io/distroless/static:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931
USER 65532:65532
COPY --from=builder /aja-operator /aja-operator
ENTRYPOINT ["/aja-operator"]
