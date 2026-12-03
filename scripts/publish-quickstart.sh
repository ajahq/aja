#!/bin/sh
# publish-quickstart.sh IMAGE: push the files of the Kubernetes quick start as an image.
#
#   scripts/publish-quickstart.sh registry.example.com/aja/aja-quickstart:0.6.0
#
# The image holds deploy/quickstart (the scripts that make a kind cluster and check it)
# and deploy/helm/aja-server (the chart they install), nothing else, so that the CI of
# aja-operator can run the check of this release without reading this repository.
# scripts/aja-compat.sh in aja-operator reads it. Needs docker and a login to the
# registry of IMAGE. Run it from the release job, never by hand.
set -eu
[ $# -eq 1 ] || { echo "usage: $0 IMAGE" >&2; exit 2; }
cd "$(dirname "$0")/.."
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
mkdir -p "$ctx/deploy/helm"
cp -R deploy/quickstart "$ctx/deploy/quickstart"
cp -R deploy/helm/aja-server "$ctx/deploy/helm/aja-server"
printf 'FROM scratch\nCOPY deploy /deploy\n' >"$ctx/Dockerfile"
docker build -q -t "$1" "$ctx" >/dev/null
docker push -q "$1" >/dev/null
echo "published $1"
