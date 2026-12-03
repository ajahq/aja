#!/bin/sh
# chart-install-test.sh: install the Helm chart into a throwaway kind cluster and
# check that the server starts. The chart tests only render; this finds the faults
# that only Kubernetes shows (how it mounts files, who owns them, what the
# NetworkPolicy lets through).
#
#   scripts/chart-install-test.sh
#
# Needs: docker, helm, curl, ssh-keygen, git. It downloads kind and kubectl
# (pinned, checked by SHA-256) into .ci-bin. Set AJA_CHART_PREV_TAG=vX.Y.Z to name
# the release the upgrade test starts from (default: the newest v* tag other than
# the version in Chart.yaml). The script ends with exit status 0 only when every
# check passed. It deletes its cluster on exit.
set -eu

KIND_VERSION=v0.31.0
KIND_SHA=eb244cbafcc157dff60cf68693c14c9a75c4e6e6fedaf9cd71c58117cb93e3fa
KUBECTL_VERSION=v1.35.1
KUBECTL_SHA=36e2f4ac66259232341dd7866952d64a958846470f6a9a6a813b9117bd965207
# The image repository of the previous release (for the upgrade test). CI sets
# AJA_IMAGE_REPO to its own registry; REGISTRY_USERNAME and REGISTRY_PASSWORD
# log in to it when it needs a login.
IMAGE_REPO=${AJA_IMAGE_REPO:-ghcr.io/ajahq/aja-server}
REGISTRY=${IMAGE_REPO%%/*}

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
CHART=deploy/helm/aja-server
BIN=$ROOT/.ci-bin
WORK=$(mktemp -d "$ROOT/.ci-chart.XXXXXX")
CLUSTER=aja-ci-$$
PF_PID=
JOINED=
export PATH="$BIN:$PATH"
export KUBECONFIG="$WORK/kubeconfig"

say() { echo "chart-install-test: $*"; }
die() { echo "chart-install-test: FAIL: $*" >&2; exit 1; }

# Diagnostics for every namespace of the test: what an engineer needs without
# a second run.
diagnose() {
  for ns in aja-fresh aja-upgrade; do
    kubectl get ns "$ns" >/dev/null 2>&1 || continue
    echo "=== $ns: pods, pvc, networkpolicy"
    kubectl -n "$ns" get pods,pvc,networkpolicy -o wide 2>&1 || true
    echo "=== $ns: kubectl describe pod"
    kubectl -n "$ns" describe pod 2>&1 || true
    echo "=== $ns: events"
    kubectl -n "$ns" get events --sort-by=.lastTimestamp 2>&1 || true
    for pod in $(kubectl -n "$ns" get pods -o name 2>/dev/null); do
      echo "=== $ns: $pod init container copy-secrets"
      kubectl -n "$ns" logs "$pod" -c copy-secrets 2>&1 || true
      echo "=== $ns: $pod server container"
      kubectl -n "$ns" logs "$pod" -c aja-server 2>&1 || true
      echo "=== $ns: $pod server container, previous run"
      kubectl -n "$ns" logs "$pod" -c aja-server --previous 2>&1 || true
    done
  done
}

cleanup() {
  status=$?
  if [ -n "$PF_PID" ]; then kill "$PF_PID" 2>/dev/null || true; fi
  if [ "$status" -ne 0 ] && [ -f "$KUBECONFIG" ]; then diagnose || true; fi
  if [ -n "$JOINED" ]; then docker network disconnect kind "$(hostname)" >/dev/null 2>&1 || true; fi
  "$BIN/kind" delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# --- tools -----------------------------------------------------------------
mkdir -p "$BIN"
fetch() { # name url sha
  if [ -x "$BIN/$1" ] && [ "$(sha256sum "$BIN/$1" | cut -d' ' -f1)" = "$3" ]; then return; fi
  curl -fsSL --retry 3 -o "$BIN/$1" "$2"
  echo "$3  $BIN/$1" | sha256sum -c - >/dev/null || die "$1 does not match its SHA-256"
  chmod +x "$BIN/$1"
}
fetch kind "https://kind.sigs.k8s.io/dl/$KIND_VERSION/kind-linux-amd64" "$KIND_SHA"
fetch kubectl "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl" "$KUBECTL_SHA"
command -v helm >/dev/null || die "helm is not installed"

# --- cluster ---------------------------------------------------------------
# A job that is cancelled or times out is killed before cleanup runs, so its
# cluster stays on the runner, and new clusters then fail to start (the kubelet
# never gets healthy). Remove every aja-ci-* node older than 30 minutes. A run
# never lasts that long (the job limit is 15 minutes), so a cluster in use by a
# parallel job is never removed.
now=$(date +%s)
for node in $(docker ps -a --filter 'name=^aja-ci-' --format '{{.Names}}'); do
  created=$(date -d "$(docker inspect -f '{{.Created}}' "$node")" +%s 2>/dev/null) || continue
  if [ $((now - created)) -gt 1800 ]; then
    say "removing leftover test cluster node $node"
    docker rm -f "$node" >/dev/null 2>&1 || true
  fi
done
say "creating cluster $CLUSTER"
# A cluster sometimes fails to start on a loaded runner. Retry once, after
# deleting the half-made cluster; only the start retries, never the tests.
if ! kind create cluster --name "$CLUSTER" --wait 120s --kubeconfig "$WORK/kubeconfig" >"$WORK/kind.log" 2>&1; then
  cat "$WORK/kind.log"
  say "kind create cluster failed: deleting it and retrying once"
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  kind create cluster --name "$CLUSTER" --wait 120s --kubeconfig "$WORK/kubeconfig" >"$WORK/kind.log" 2>&1 || { cat "$WORK/kind.log"; die "kind create cluster failed twice"; }
fi
# A job that runs in a container reaches the API server over the docker network
# of the cluster, not over the published port on the host.
if docker inspect "$(hostname)" >/dev/null 2>&1; then
  say "running in a container: joining the kind network"
  docker network connect kind "$(hostname)" 2>/dev/null || true
  JOINED=1
  kind get kubeconfig --name "$CLUSTER" --internal >"$KUBECONFIG"
fi
kubectl get nodes
kubectl wait --for=condition=Ready node --all --timeout=120s
kubectl get storageclass

# --- images ----------------------------------------------------------------
say "building the image from this tree"
docker build -q --build-arg VERSION=ci -t "$IMAGE_REPO:ci" . >/dev/null
kind load docker-image "$IMAGE_REPO:ci" --name "$CLUSTER"

# --- the issuer role ---------------------------------------------------------
# The chart makes the issuer ClusterRole itself (rbac.k8sConnector.createClusterRole
# in ci/values-install.yaml) and binds it, so this is the role a deployer gets
# from the chart: the issuing rules, plus the rules aja may grant (grantableRules).
# The test does not bind cluster-admin, so a missing right or a wrong binding of
# the chart shows as an ERROR in the server log. The chart of the previous release
# cannot make the role, so the upgrade test makes one by hand for its releases
# only (upgrade_issuer_role below).

# --- values ----------------------------------------------------------------
# A CA key made for this run: the chart gets it as a Secret and aja must use it.
ssh-keygen -q -t ed25519 -N '' -C ci -f "$WORK/ca_key"
EXPECT_PUB=$(cut -d' ' -f1,2 "$WORK/ca_key.pub")

# The API server addresses, as the pod sees them.
SVC_IP=$(kubectl -n default get svc kubernetes -o jsonpath='{.spec.clusterIP}')
EP_IPS=$(kubectl -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[*].endpoints[*].addresses[*]}')
[ -n "$SVC_IP" ] && [ -n "$EP_IPS" ] || die "could not find the API server addresses"
say "API server addresses: $SVC_IP $EP_IPS"
{
  echo "networkPolicy:"
  echo "  egress:"
  echo "    apiServerCIDRs:"
  echo "      - $SVC_IP/32"
  for ip in $EP_IPS; do echo "      - $ip/32"; done
  # The Targets text names a cluster, so egress needs an entry for it too.
  echo "    extra:"
  echo "      - name: this-cluster"
  echo "        cidr: $SVC_IP/32"
  echo "        ports: [443]"
} >"$WORK/values-api.yaml"

# Arguments shared by every install of the branch chart. $1: the chart, $2: the image tag.
common_args() {
  echo "-f $CHART/ci/values-install.yaml -f $WORK/values-api.yaml" \
    "--set image.repository=$IMAGE_REPO --set image.tag=$2" \
    "--set-file secrets.create.caKey=$WORK/ca_key" \
    "--set-file policy.people=$CHART/ci/seed-people.aja" \
    "--set-file policy.targets=$CHART/ci/seed-targets.aja" \
    "--set-file policy.rules=$CHART/ci/seed-rules.aja"
}

# install_or_upgrade NS NAME CHARTDIR TAG [extra helm args]
release() {
  ns=$1; name=$2; dir=$3; tag=$4; shift 4
  # shellcheck disable=SC2046
  helm upgrade --install "$name" "$dir" -n "$ns" --create-namespace \
    --set fullnameOverride="$name" $(common_args "$dir" "$tag") "$@" \
    --wait --timeout 3m >"$WORK/helm.log" 2>&1 || { cat "$WORK/helm.log"; die "helm install/upgrade of $name ($dir, image $tag) failed or did not become ready"; }
  say "$name: helm release ready ($dir, image $tag)"
}

# --- checks ----------------------------------------------------------------
pod_of() { kubectl -n "$1" get pods -l app.kubernetes.io/name=aja-server -o jsonpath='{.items[0].metadata.name}'; }

# check_server NS NAME: ready, the CA is the one supplied, /signin answers, the log is clean.
check_server() {
  ns=$1; name=$2
  kubectl -n "$ns" rollout status "deployment/$name" --timeout=180s
  pod=$(pod_of "$ns")
  [ "$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].ready}')" = true ] || die "$name: pod $pod is not Ready"
  sa="system:serviceaccount:$ns:$name"
  [ "$(kubectl auth can-i list roles -n default --as "$sa")" = yes ] || die "$name: the chart's binding does not give its ServiceAccount the issuer role"
  [ "$(kubectl auth can-i list secrets -n default --as "$sa")" = no ] || die "$name: the ServiceAccount can read Secrets: it holds more than the issuer role"
  restarts=$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].restartCount}')
  [ "$restarts" = 0 ] || die "$name: the server container restarted $restarts times"

  kubectl -n "$ns" port-forward "svc/$name" 18740:80 >"$WORK/pf.log" 2>&1 &
  PF_PID=$!
  ok=
  for _ in $(seq 1 30); do
    if curl -fsS -o /dev/null http://127.0.0.1:18740/readyz 2>/dev/null; then ok=1; break; fi
    sleep 1
  done
  [ -n "$ok" ] || { cat "$WORK/pf.log"; die "$name: /readyz through the port-forward did not answer 200"; }

  curl -fsS http://127.0.0.1:18740/ca.pub >"$WORK/ca.pub" || die "$name: GET /ca.pub failed"
  [ "$(grep -c . "$WORK/ca.pub")" = 1 ] || die "$name: /ca.pub does not hold exactly one key"
  GOT_PUB=$(cut -d' ' -f1,2 "$WORK/ca.pub")
  [ "$GOT_PUB" = "$EXPECT_PUB" ] || die "$name: /ca.pub is not the CA key the chart was given"
  code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18740/signin)
  [ "$code" = 200 ] || die "$name: GET /signin answered $code, want 200"
  kill "$PF_PID" 2>/dev/null || true
  wait "$PF_PID" 2>/dev/null || true
  PF_PID=

  kubectl -n "$ns" logs "$pod" -c aja-server >"$WORK/server.log" 2>&1
  kubectl -n "$ns" logs "$pod" -c copy-secrets >"$WORK/init.log" 2>&1
  grep 'ssh ca key' "$WORK/server.log" | grep -q 'configured' || { cat "$WORK/server.log"; die "$name: no log line that says the CA key is 'configured'"; }
  for f in server init; do
    if grep -Eiq '"level":"(warn|error)"|level=(warn|error)' "$WORK/$f.log"; then
      grep -Ei '"level":"(warn|error)"|level=(warn|error)' "$WORK/$f.log"
      die "$name: the $f log has a WARN or ERROR line"
    fi
  done
  say "$name: pod $pod Ready, CA key as given, /readyz and /signin answer, log clean"
}

# upgrade_issuer_role: a role by hand, with the same issuing rules and the pods
# rule of the seed target as the chart's.
upgrade_issuer_role() {
  kubectl create clusterrole aja-ci-upgrade-issuer \
    --verb=create,get,list,delete --resource=serviceaccounts,roles.rbac.authorization.k8s.io,rolebindings.rbac.authorization.k8s.io
  kubectl patch clusterrole aja-ci-upgrade-issuer --type=json -p '[
    {"op":"add","path":"/rules/-","value":{"apiGroups":[""],"resources":["serviceaccounts/token"],"verbs":["create"]}},
    {"op":"add","path":"/rules/-","value":{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]}}]'
}

# --- 1: a fresh install of this tree ----------------------------------------
say "fresh install"
release aja-fresh aja-fresh "$CHART" ci
check_server aja-fresh aja-fresh

# The install notes say that aja can grant nothing when the chart makes the issuer
# role with no grantable rules (helm template does not print notes; a client-side
# dry run of install does), and say nothing of the kind when rules are listed.
say "notes of the issuer role"
# shellcheck disable=SC2046
helm install aja-notes "$CHART" -n aja-notes --dry-run=client --set fullnameOverride=aja-notes \
  $(common_args "$CHART" ci) --set rbac.k8sConnector.grantableRules=null >"$WORK/notes.log" 2>&1 || { cat "$WORK/notes.log"; die "helm install --dry-run=client failed"; }
grep -q 'aja can grant nothing' "$WORK/notes.log" || { cat "$WORK/notes.log"; die "the notes do not say that aja can grant nothing when no rule is listed"; }
helm get notes aja-fresh -n aja-fresh >"$WORK/notes.log" 2>&1
! grep -q 'aja can grant nothing' "$WORK/notes.log" || die "the notes say that aja can grant nothing although the values list a rule"

# --- 2: an upgrade -----------------------------------------------------------
# The upgrade release takes its CA key from a Secret made out of band
# (secrets.existingSecret, the way a real install does it), so the fresh install
# above covers secrets.create and this one covers existingSecret. It also lets an
# older release start from the same values (0.4.9 and older did not fill the
# Secret of secrets.create).
kubectl create namespace aja-upgrade
kubectl -n aja-upgrade create secret generic aja-upgrade-secrets --from-file=ca_key="$WORK/ca_key"
UP_SECRET="--set secrets.create.enabled=false --set secrets.existingSecret=aja-upgrade-secrets"
# The previous release's chart cannot make the issuer role, and a binding cannot
# change its roleRef, so the whole upgrade test binds a role made by hand. The
# fresh install above covers createClusterRole.
upgrade_issuer_role
UP_SECRET="$UP_SECRET --set rbac.k8sConnector.createClusterRole=false --set rbac.k8sConnector.clusterRole=aja-ci-upgrade-issuer"
# From the last release when its image and chart can be had; else from this tree.
CUR=$(sed -n 's/^version: *"\{0,1\}\([^"]*\)"\{0,1\} *$/\1/p' "$CHART/Chart.yaml")
PREV=${AJA_CHART_PREV_TAG:-}
if [ -z "$PREV" ]; then
  PREV=$(git ls-remote --tags --refs origin 'v*' 2>/dev/null | sed 's|.*refs/tags/||' | grep -v "^v$CUR\$" | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1 || true)
fi
PREV_OK=
if [ -n "$PREV" ]; then
  PV=${PREV#v}
  say "previous release: $PREV"
  if { git rev-parse -q --verify "refs/tags/$PREV" >/dev/null || git fetch -q --depth=1 origin "refs/tags/$PREV:refs/tags/$PREV" 2>"$WORK/fetch.log"; } \
     && mkdir -p "$WORK/prev" && git archive "$PREV" deploy/helm/aja-server | tar -x -C "$WORK/prev"; then
    if [ -n "${REGISTRY_USERNAME:-}" ] && [ -n "${REGISTRY_PASSWORD:-}" ]; then
      printf '%s' "$REGISTRY_PASSWORD" | docker login "$REGISTRY" -u "$REGISTRY_USERNAME" --password-stdin >/dev/null 2>&1 || true
    fi
    if docker pull -q "$IMAGE_REPO:$PV" >"$WORK/pull.log" 2>&1; then
      kind load docker-image "$IMAGE_REPO:$PV" --name "$CLUSTER"
      PREV_OK=1
    else
      cat "$WORK/pull.log"
    fi
  else
    cat "$WORK/fetch.log" 2>/dev/null || true
  fi
fi

if [ -n "$PREV_OK" ]; then
  say "upgrade test: release $PREV, then this tree"
  release aja-upgrade aja-upgrade "$WORK/prev/deploy/helm/aja-server" "$PV" $UP_SECRET
  check_server aja-upgrade aja-upgrade
  UID_BEFORE=$(kubectl -n aja-upgrade get pod "$(pod_of aja-upgrade)" -o jsonpath='{.metadata.uid}')
  release aja-upgrade aja-upgrade "$CHART" ci $UP_SECRET
else
  echo "chart-install-test: WARNING: no previous release available (tag '${PREV:-none}'; its chart or image could not be fetched)." >&2
  echo "chart-install-test: WARNING: the upgrade test installs this tree twice instead." >&2
  release aja-upgrade aja-upgrade "$CHART" ci $UP_SECRET
  check_server aja-upgrade aja-upgrade
  UID_BEFORE=$(kubectl -n aja-upgrade get pod "$(pod_of aja-upgrade)" -o jsonpath='{.metadata.uid}')
  release aja-upgrade aja-upgrade "$CHART" ci $UP_SECRET --set podAnnotations.ci-upgrade=second
fi
UID_AFTER=$(kubectl -n aja-upgrade get pod "$(pod_of aja-upgrade)" -o jsonpath='{.metadata.uid}')
[ "$UID_BEFORE" != "$UID_AFTER" ] || die "the upgrade did not restart the pod"
check_server aja-upgrade aja-upgrade
say "upgrade: pod restarted ($UID_BEFORE to $UID_AFTER), Ready, same CA key"

# One more change on the new version: the pod restarts again on the state it wrote.
release aja-upgrade aja-upgrade "$CHART" ci $UP_SECRET --set podAnnotations.ci-upgrade=third
check_server aja-upgrade aja-upgrade
say "all checks passed"
