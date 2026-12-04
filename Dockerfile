# The build stages run on the build host (BUILDPLATFORM) and cross-compile for the target
# (TARGETARCH), so a multi-platform build needs no emulation.
# Base images are pinned by multi-arch index digest; Dependabot proposes updates.
FROM --platform=$BUILDPLATFORM golang:1.26.11@sha256:dd1390438221f8eeb6ac8d2c298a22a55a7212a09d2e66bee100f6103e036d62 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
# deploy/aws holds the Terraform and CloudFormation files the docs embed.
COPY deploy/aws ./deploy/aws
# VERSION is the release (e.g. 0.1.0) for tagged builds; "dev" otherwise.
ARG VERSION=dev
# The agent clients for /download/aja?os=&arch= and their SHA256SUMS. They do not depend on
# the target platform, so this runs before ARG TARGETARCH and one build serves every platform.
COPY scripts/build-clients.sh ./scripts/build-clients.sh
RUN sh scripts/build-clients.sh /clients "${VERSION}"
# The server binary, for the target platform. An empty TARGETARCH (a builder that does not
# set it) builds for the build host.
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -X main.version=${VERSION}" -o /aja ./cmd/aja

# Only the clients, for `docker build --target clients --output`: the release workflow
# attaches them to the GitHub release.
FROM scratch AS clients
COPY --from=builder /clients /

FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
USER 65532:65532
COPY --from=builder /aja /aja
COPY --from=builder /clients /clients
ENTRYPOINT ["/aja"]
CMD ["server", "--config", "/etc/aja/config.json"]
