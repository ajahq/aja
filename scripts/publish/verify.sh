#!/bin/sh
# verify.sh <dir>
#
# Builds and tests an export on its own: go build, go vet, go test. It proves that the
# allowlist did not drop a file the code needs. The directory is mounted read-only, so
# this step cannot change what is later pushed.
#
# With a Go toolchain and node on PATH they are used. Otherwise the steps run in the
# Docker image that CI uses (GO_IMAGE), with node copied out of node:22 like the `test`
# job of .gitea/workflows/ci.yaml. The container has no network: the repository vendors
# its dependencies, so a build that needs the network is a finding.
set -eu

[ $# -eq 1 ] || { echo "usage: verify.sh <dir>" >&2; exit 2; }
dir=$(cd "$1" && pwd)
GO_IMAGE=${GO_IMAGE:-golang:1.26.11}   # the image of .gitea/workflows/ci.yaml
NODE_IMAGE=${NODE_IMAGE:-node:22-bookworm}

[ -f "$dir/go.mod" ] || { echo "verify.sh: $dir/go.mod is missing" >&2; exit 1; }

STEPS='node --version && go build ./... && go vet ./... && go test -count=1 ./...'

if command -v go >/dev/null 2>&1 && command -v node >/dev/null 2>&1; then
  # Go may want to write its cache and build files, but never into the export.
  work=$(mktemp -d)
  trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
  cp -a "$dir/." "$work/"
  (cd "$work" && GOFLAGS=-mod=vendor AJA_REQUIRE_NODE=1 sh -c "$STEPS")
else
  docker run --rm -v aja-node:/n "$NODE_IMAGE" cp /usr/local/bin/node /n/node
  docker run --rm --network none \
    -v aja-gocache:/root/.cache/go-build -v aja-node:/opt/node:ro -v "$dir":/src:ro -w /src \
    -e GOFLAGS=-mod=vendor -e GOTMPDIR=/tmp -e CGO_ENABLED=0 -e AJA_REQUIRE_NODE=1 \
    -e PATH=/opt/node:/usr/local/go/bin:/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    "$GO_IMAGE" sh -c "$STEPS"
fi
echo "verify.sh: ok"
