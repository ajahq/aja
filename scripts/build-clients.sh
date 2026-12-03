#!/bin/sh
# Cross-compile the aja client (cmd/aja) for every platform that the server
# offers at /download/aja?os=&arch=. Used by the Dockerfile and by the CI
# "clients" job, so a broken cross-compile fails on every branch.
# Usage: build-clients.sh OUTDIR [VERSION]
# Writes OUTDIR/aja-<os>-<arch> and OUTDIR/SHA256SUMS.
set -eu
out=${1:?usage: build-clients.sh OUTDIR [VERSION]}
version=${2:-dev}
mkdir -p "$out"
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
	os=${target%/*}
	arch=${target#*/}
	echo "build $os/$arch"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -mod=vendor -buildvcs=false -trimpath \
		-ldflags="-s -X main.version=${version}" -o "$out/aja-$os-$arch" ./cmd/aja
done
(cd "$out" && sha256sum aja-linux-amd64 aja-linux-arm64 aja-darwin-amd64 aja-darwin-arm64 >SHA256SUMS)
ls -l "$out"
