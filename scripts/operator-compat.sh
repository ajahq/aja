#!/bin/sh
# operator-compat.sh: check this tree of aja against the latest released aja-operator.
# It runs the Kubernetes quick start check (deploy/quickstart/verify.sh) on a throwaway
# kind cluster, with aja built from this tree and the operator from its release. It
# takes about 15 minutes.
#
# The operator chart and image come from the registry in AJA_REGISTRY: the release
# of the operator pushes the chart (aja/charts/aja-operator) next to the image
# (aja/aja-operator). The job token of this repository may not read the repository of
# the operator, so the registry is the way to get them.
#
#   scripts/operator-compat.sh
#
# Needs: docker, curl, sha256sum. It downloads kind, kubectl and helm (pinned, checked
# by SHA-256) into .ci-bin. REGISTRY_USERNAME and REGISTRY_PASSWORD log in to the
# registry. Set AJA_COMPAT_VERSION=X.Y.Z to test another release of the operator
# (default: the newest). It fails when no release of the operator has pushed its chart.
set -eu

REGISTRY=${AJA_REGISTRY:?AJA_REGISTRY is required: the registry that holds the release}
KIND_VERSION=v0.31.0
KIND_SHA=eb244cbafcc157dff60cf68693c14c9a75c4e6e6fedaf9cd71c58117cb93e3fa
KUBECTL_VERSION=v1.35.1
KUBECTL_SHA=36e2f4ac66259232341dd7866952d64a958846470f6a9a6a813b9117bd965207
HELM_VERSION=v3.20.0
HELM_SHA=dbb4c8fc8e19d159d1a63dda8db655f9ffa4aac1b9a6b188b34a40957119b286
# The container that runs the check. It has docker, bash, curl and openssl, and it is
# the image of the CI job, so the host has it already.
RUN_IMAGE=${AJA_COMPAT_RUN_IMAGE:-catthehacker/ubuntu:act-latest}

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
BIN=$ROOT/.ci-bin
WORK=$ROOT/.ci-compat
RUN=${GITHUB_RUN_ID:-$$}
CLUSTER=aja-ci-compat-$RUN
# One port for each run, so that two runs on one runner do not meet.
PORT=$((18000 + RUN % 1000))

say() { echo "operator-compat: $*"; }
die() { echo "operator-compat: FAIL: $*" >&2; exit 1; }

cleanup() {
  status=$?
  "$BIN/kind" delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  # The docker login of this run is in the workspace: remove it.
  rm -rf "$WORK/docker-config" "$WORK/tmp" "$WORK/linux-amd64"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

mkdir -p "$BIN" "$WORK/tmp" "$WORK/docker-config"
export DOCKER_CONFIG=$WORK/docker-config
export PATH="$BIN:$PATH"

fetch() { # name url sha [member of a tar.gz]
  if [ -n "${4:-}" ]; then
    curl -fsSL --retry 3 -o "$WORK/$1.tgz" "$2"
    echo "$3  $WORK/$1.tgz" | sha256sum -c - >/dev/null || die "$1 does not match its SHA-256"
    tar -xzf "$WORK/$1.tgz" -C "$WORK" "$4"
    mv "$WORK/$4" "$BIN/$1"
  else
    curl -fsSL --retry 3 -o "$BIN/$1" "$2"
    echo "$3  $BIN/$1" | sha256sum -c - >/dev/null || die "$1 does not match its SHA-256"
  fi
  chmod +x "$BIN/$1"
}
fetch kind "https://kind.sigs.k8s.io/dl/$KIND_VERSION/kind-linux-amd64" "$KIND_SHA"
fetch kubectl "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl" "$KUBECTL_SHA"
fetch helm "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz" "$HELM_SHA" linux-amd64/helm

[ -n "${REGISTRY_USERNAME:-}" ] && [ -n "${REGISTRY_PASSWORD:-}" ] || die "REGISTRY_USERNAME and REGISTRY_PASSWORD are not set"
printf '%s' "$REGISTRY_PASSWORD" | docker login "$REGISTRY" -u "$REGISTRY_USERNAME" --password-stdin >/dev/null 2>&1 || die "docker login to $REGISTRY failed"
printf '%s' "$REGISTRY_PASSWORD" | helm registry login "$REGISTRY" -u "$REGISTRY_USERNAME" --password-stdin >/dev/null 2>&1 || die "helm registry login to $REGISTRY failed"

# newest_release REPO: the newest tag X.Y.Z of a repository in the registry. A repository
# that does not exist has none; any other failure stops the script.
newest_release() {
  code=$(curl -sS -o "$WORK/tags.json" -w '%{http_code}' -u "$REGISTRY_USERNAME:$REGISTRY_PASSWORD" \
    "https://$REGISTRY/v2/$1/tags/list?n=1000") || die "cannot list the tags of $1"
  case $code in
    200) ;;
    404) return 0 ;;
    *) die "the registry answered $code to the tag list of $1" ;;
  esac
  tr ',' '\n' <"$WORK/tags.json" | sed -n 's/.*"\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)".*/\1/p' |
    sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1
}

OP=${AJA_COMPAT_VERSION:-$(newest_release aja/charts/aja-operator)}
if [ -z "$OP" ]; then
  say "ERROR: no release of aja-operator has pushed its chart (aja/charts/aja-operator) to $REGISTRY."
  exit 1
fi
say "aja-operator $OP with aja of this tree"

# --- the operator: the release chart and the release image ---------------------------
rm -rf "$WORK/operator-chart" "$WORK/operator-src"
mkdir -p "$WORK/operator-chart" "$WORK/operator-src"
helm pull "oci://$REGISTRY/aja/charts/aja-operator" --version "$OP" --untar --untardir "$WORK/operator-chart" >/dev/null ||
  die "cannot pull the chart aja-operator $OP"
[ -f "$WORK/operator-chart/aja-operator/Chart.yaml" ] || die "the chart aja-operator $OP has no Chart.yaml"
# kind.sh --build builds the image from AJA_OPERATOR_SRC. Here it is a directory with a
# Dockerfile that only names the release image, so that kind.sh loads it as it is.
docker pull -q "$REGISTRY/aja/aja-operator:$OP" >/dev/null || die "cannot pull aja-operator:$OP"
printf 'FROM %s/aja/aja-operator:%s\n' "$REGISTRY" "$OP" >"$WORK/operator-src/Dockerfile"

# --- remove clusters that an earlier run left behind ---------------------------------
now=$(date +%s)
for node in $(docker ps -a --filter 'name=^aja-ci-compat-' --format '{{.Names}}'); do
  created=$(date -d "$(docker inspect -f '{{.Created}}' "$node")" +%s 2>/dev/null) || continue
  if [ $((now - created)) -gt 3600 ]; then
    say "removing leftover cluster node $node"
    docker rm -f "$node" >/dev/null 2>&1 || true
  fi
done

# --- the check ------------------------------------------------------------------------
# The check talks to https://localhost:PORT, and the browser container shares the
# network of the docker host. A job container does not, so the check runs in a
# container on the host network. The workspace is at the same path on the host.
say "running verify.sh (about 15 minutes)"
docker run --rm --network host \
  -v /var/run/docker.sock:/var/run/docker.sock -v "$ROOT":"$ROOT" -w "$ROOT" \
  -e HOME="$WORK/tmp" -e TMPDIR="$WORK/tmp" -e DOCKER_CONFIG \
  -e PATH="$BIN:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  -e AJA_SRC="$ROOT" -e AJA_OPERATOR_SRC="$WORK/operator-src" \
  -e AJA_OPERATOR_CHART="$WORK/operator-chart/aja-operator" \
  "$RUN_IMAGE" "$ROOT/deploy/quickstart/verify.sh" --build --name "$CLUSTER" --port "$PORT"
say "passed: aja-operator $OP with aja of this tree"
