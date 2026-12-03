#!/bin/sh
# ci-tools.sh DIR TOOL...: put pinned releases of helm, kind and kubectl (linux/amd64) in DIR.
# Each download is checked against its SHA-256. CI and scripts/chart-install-test.sh use it, so
# the versions are pinned in one place.
#
#   scripts/ci-tools.sh "$RUNNER_TEMP/bin" helm kind kubectl
set -eu
HELM_VERSION=v3.20.0
HELM_SHA=dbb4c8fc8e19d159d1a63dda8db655f9ffa4aac1b9a6b188b34a40957119b286
KIND_VERSION=v0.31.0
KIND_SHA=eb244cbafcc157dff60cf68693c14c9a75c4e6e6fedaf9cd71c58117cb93e3fa
KUBECTL_VERSION=v1.35.1
KUBECTL_SHA=36e2f4ac66259232341dd7866952d64a958846470f6a9a6a813b9117bd965207

dir=${1:?usage: ci-tools.sh DIR TOOL...}
shift
mkdir -p "$dir"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# have NAME SHA: true when DIR/NAME is already the pinned file (a binary, so its own hash).
have() { [ -x "$dir/$1" ] && [ "$(sha256sum "$dir/$1" | cut -d' ' -f1)" = "$2" ]; }
# fetch NAME URL SHA: download a binary and check it.
fetch() {
  have "$1" "$3" && return 0
  curl -fsSL --retry 3 -o "$tmp/$1" "$2"
  echo "$3  $tmp/$1" | sha256sum -c - >/dev/null || { echo "ci-tools: $1 does not match its SHA-256" >&2; exit 1; }
  install -m 755 "$tmp/$1" "$dir/$1"
}

for tool in "$@"; do
  case $tool in
    helm)
      # The SHA-256 is the one of the archive, so the installed binary is checked by its version.
      if [ "$("$dir/helm" version --short 2>/dev/null | cut -d+ -f1)" != "$HELM_VERSION" ]; then
        curl -fsSL --retry 3 -o "$tmp/helm.tgz" "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz"
        echo "$HELM_SHA  $tmp/helm.tgz" | sha256sum -c - >/dev/null || { echo "ci-tools: helm does not match its SHA-256" >&2; exit 1; }
        tar -xzf "$tmp/helm.tgz" -C "$tmp" linux-amd64/helm
        install -m 755 "$tmp/linux-amd64/helm" "$dir/helm"
      fi
      ;;
    kind) fetch kind "https://kind.sigs.k8s.io/dl/$KIND_VERSION/kind-linux-amd64" "$KIND_SHA" ;;
    kubectl) fetch kubectl "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl" "$KUBECTL_SHA" ;;
    *) echo "ci-tools: unknown tool $tool" >&2; exit 2 ;;
  esac
done
