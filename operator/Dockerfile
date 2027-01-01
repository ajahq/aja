# Build from the root of the repository: docker build -f operator/Dockerfile .
# The build stage runs on the build host (BUILDPLATFORM) and cross-compiles for the target
# (TARGETARCH), so a multi-platform build needs no emulation.
# Base images are pinned by multi-arch index digest; Dependabot proposes updates.
FROM --platform=$BUILDPLATFORM golang:1.26.12@sha256:32e4116251cf38ec753a68834050bf4c973d3fd6678ffc02a0d932d1bcd4b0f3 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY operator ./operator
# An empty TARGETARCH (a builder that does not set it) builds for the build host.
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags=-s -o /aja-operator ./operator/cmd/aja-operator

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
USER 65532:65532
COPY --from=builder /aja-operator /aja-operator
ENTRYPOINT ["/aja-operator"]
