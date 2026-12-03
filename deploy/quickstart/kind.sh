#!/usr/bin/env bash
# kind.sh: the aja Kubernetes quick start. It makes a kind cluster, installs
# aja-server with Helm and puts a TLS proxy in front of it, so that you reach aja
# at https://localhost:8443 and can make a passkey. After you make the passkey,
# `kind.sh --operator` installs aja-operator, which trusts that passkey.
#
#   deploy/quickstart/kind.sh               make the cluster and install aja-server
#   deploy/quickstart/kind.sh --operator    install aja-operator for your passkey
#   deploy/quickstart/kind.sh --delete      delete the cluster and its files
#
# Options:
#   --build         build both images from local source and load them into kind
#                   (AJA_SRC and AJA_OPERATOR_SRC). Without it, the cluster pulls
#                   ghcr.io/ajahq/aja-server and ghcr.io/ajahq/aja-operator.
#   --name NAME     the cluster name (default aja-quickstart)
#   --port PORT     the host port for https (default 8443, on 127.0.0.1 only)
#
# Environment:
#   AJA_SRC               the aja checkout (default: the checkout of this script)
#   AJA_OPERATOR_SRC      the aja-operator checkout (needed by --build, and by the
#                         chart when AJA_OPERATOR_CHART is not set)
#   AJA_CHARTS_OCI        the chart registry (default oci://ghcr.io/ajahq/charts)
#   AJA_SERVER_CHART      the server chart (default: $AJA_SRC/deploy/helm/aja-server)
#   AJA_OPERATOR_CHART    the operator chart (default: the chart in
#                         $AJA_OPERATOR_SRC, else $AJA_CHARTS_OCI/aja-operator)
#   AJA_QS_DIR            where the script keeps the certificate (default
#                         ~/.aja-quickstart)
#   KUBECONFIG            the kubeconfig that kind writes to. The script uses only
#                         the context kind-NAME and never changes another one.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
NAME=aja-quickstart
PORT=8443
BUILD=0
MODE=up
NS=aja-system
IMAGE_TAG=quickstart-local
SERVER_IMAGE=ghcr.io/ajahq/aja-server
OPERATOR_IMAGE=ghcr.io/ajahq/aja-operator

say() { printf '==> %s\n' "$*"; }
die() { printf 'kind.sh: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case $1 in
    --build) BUILD=1 ;;
    --operator) MODE=operator ;;
    --delete) MODE=delete ;;
    --name) [ $# -ge 2 ] || die "--name needs a value"; NAME=$2; shift ;;
    --port) [ $# -ge 2 ] || die "--port needs a value"; PORT=$2; shift ;;
    -h | --help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done

case $PORT in '' | *[!0-9]*) die "--port must be a number" ;; esac
CTX=kind-$NAME
STATE_DIR=${AJA_QS_DIR:-$HOME/.aja-quickstart}/$NAME
AJA_SRC=${AJA_SRC:-$(cd "$here/../.." && pwd)}
AJA_CHARTS_OCI=${AJA_CHARTS_OCI:-oci://ghcr.io/ajahq/charts}
AJA_SERVER_CHART=${AJA_SERVER_CHART:-$AJA_SRC/deploy/helm/aja-server}
if [ -z "${AJA_OPERATOR_CHART:-}" ]; then
  if [ -n "${AJA_OPERATOR_SRC:-}" ]; then
    AJA_OPERATOR_CHART=$AJA_OPERATOR_SRC/deploy/helm/aja-operator
  else
    AJA_OPERATOR_CHART=$AJA_CHARTS_OCI/aja-operator
  fi
fi

k() { kubectl --context "$CTX" "$@"; }
h() { helm --kube-context "$CTX" "$@"; }

need() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed"
  done
}

cluster_exists() { kind get clusters 2>/dev/null | grep -Fxq "$NAME"; }

# ---------------------------------------------------------------- delete
if [ "$MODE" = delete ]; then
  need kind
  if cluster_exists; then
    say "deleting the kind cluster $NAME"
    kind delete cluster --name "$NAME"
  else
    say "no kind cluster named $NAME"
  fi
  rm -rf "$STATE_DIR"
  exit 0
fi

need docker kind helm kubectl curl
docker info >/dev/null 2>&1 || die "docker is not running"
cluster_exists || [ "$MODE" = up ] || die "no kind cluster named $NAME: run kind.sh first"

# ------------------------------------------------------------- operator
install_operator() {
  [ -d "$AJA_OPERATOR_CHART" ] || case $AJA_OPERATOR_CHART in oci://*) ;; *) die "no operator chart at $AJA_OPERATOR_CHART" ;; esac
  k -n "$NS" rollout status deploy/aja-server --timeout=120s >/dev/null

  # The operator trusts the public keys of the people who may approve. aja
  # writes them: `aja operator-values` prints the trust: block for the cluster
  # (the cluster, the API server, the relying party and one entry for each
  # passkey of each approver; public keys only). The command runs in the
  # aja-server pod, where the state is. The fingerprints catch mistakes, not a
  # compromised aja: for a real cluster also read the log of the operator.
  say "getting the trust values for your passkey from aja"
  local approvers="$STATE_DIR/trust-values.yaml"
  k -n "$NS" exec deploy/aja-server -c aja-server -- /aja operator-values \
    --config /etc/aja/config.json --cluster quickstart >"$approvers" ||
    die "aja could not print the trust values (kubectl --context $CTX -n $NS logs deploy/aja-server)"
  chmod 600 "$approvers"
  grep -q 'credential_id:' "$approvers" || die "aja has no passkey for an approver yet: open the setup link and make one first"

  # The operator NetworkPolicy lets the pod reach only DNS and the API server.
  local svc eps cidrs
  svc=$(k -n default get svc kubernetes -o jsonpath='{.spec.clusterIP}')
  eps=$(k -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[*].endpoints[*].addresses[*]}')
  [ -n "$svc" ] && [ -n "$eps" ] || die "could not find the addresses of the API server"
  cidrs="$svc/32"
  local ip
  for ip in $eps; do cidrs="$cidrs,$ip/32"; done

  local img=()
  # --build at the first run left a mark: the operator image is the local one.
  if [ "$BUILD" = 1 ] || [ -f "$STATE_DIR/built" ]; then img=(--set "image.repository=$OPERATOR_IMAGE" --set "image.tag=$IMAGE_TAG"); fi

  say "installing aja-operator"
  h upgrade --install aja-operator "$AJA_OPERATOR_CHART" --namespace "$NS" \
    -f "$approvers" \
    --set 'trust.namespaces.demo.pods={get,list}' \
    --set 'trust.namespaces.demo.pods/log={get}' \
    --set "networkPolicy.apiServerCIDRs={$cidrs}" \
    "${img[@]}" --wait --timeout 180s >/dev/null
  k -n "$NS" rollout status deploy/aja-operator --timeout=120s
  say "aja-operator is ready. It trusts these keys (the fingerprints are also on Settings > Passkeys in aja):"
  k -n "$NS" logs deploy/aja-operator 2>/dev/null | grep -F '"approver_loaded"' | sed 's/^/  /' || true
  cat <<EOF

Next (the guide has the detail: docs/quickstart-kubernetes.md):
  1. Enroll an agent:   aja enroll --server https://localhost:$PORT --name demo-agent --label demo --wait
     Then approve it on the Agents page, under "Waiting to join".
  2. Request access:    aja k8s --server https://localhost:$PORT --cluster quickstart --namespace demo \\
                          --rule pods:get,list --ttl 10m --reason "read the demo pods"
  3. Open the approval link that aja prints. Check the scope. Approve it with your passkey.
EOF
}

# ------------------------------------------------------------------ cert
# The certificate is for localhost only. A browser accepts a passkey on a page
# only when it trusts the certificate. mkcert makes a certificate from a local
# CA that it can install in the trust store. Without mkcert, the script makes
# its own CA with openssl and you trust ca.pem yourself.
make_cert() {
  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR"
  if [ -f "$STATE_DIR/tls.crt" ] && [ -f "$STATE_DIR/tls.key" ] && [ -f "$STATE_DIR/ca.pem" ]; then
    return
  fi
  if command -v mkcert >/dev/null 2>&1; then
    say "making a certificate for localhost with mkcert"
    mkcert -cert-file "$STATE_DIR/tls.crt" -key-file "$STATE_DIR/tls.key" localhost 127.0.0.1 ::1 >/dev/null 2>&1
    cp "$(mkcert -CAROOT)/rootCA.pem" "$STATE_DIR/ca.pem"
  else
    need openssl
    say "making a local CA and a certificate for localhost with openssl"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
      -subj "/CN=aja quickstart local CA" -keyout "$STATE_DIR/ca.key" -out "$STATE_DIR/ca.pem" >/dev/null 2>&1
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -subj "/CN=localhost" -keyout "$STATE_DIR/tls.key" -out "$STATE_DIR/tls.csr" >/dev/null 2>&1
    printf 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' >"$STATE_DIR/tls.ext"
    openssl x509 -req -in "$STATE_DIR/tls.csr" -CA "$STATE_DIR/ca.pem" -CAkey "$STATE_DIR/ca.key" -CAcreateserial \
      -days 30 -extfile "$STATE_DIR/tls.ext" -out "$STATE_DIR/tls.crt" >/dev/null 2>&1
    rm -f "$STATE_DIR/tls.csr" "$STATE_DIR/tls.ext" "$STATE_DIR/ca.srl"
  fi
  chmod 600 "$STATE_DIR"/*.key
}

if [ "$MODE" = operator ]; then
  install_operator
  exit 0
fi

# -------------------------------------------------------------------- up
case $AJA_SERVER_CHART in oci://*) ;; *) [ -d "$AJA_SERVER_CHART" ] || die "no server chart at $AJA_SERVER_CHART" ;; esac
if [ "$BUILD" = 1 ]; then
  [ -n "${AJA_OPERATOR_SRC:-}" ] || die "--build needs AJA_OPERATOR_SRC (the aja-operator checkout)"
  [ -f "$AJA_SRC/Dockerfile" ] || die "no Dockerfile in AJA_SRC ($AJA_SRC)"
  [ -f "$AJA_OPERATOR_SRC/Dockerfile" ] || die "no Dockerfile in AJA_OPERATOR_SRC ($AJA_OPERATOR_SRC)"
  version=$(sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$AJA_SRC/deploy/helm/aja-server/Chart.yaml" | head -n1)
  say "building the images from local source"
  mkdir -p "$STATE_DIR"
  touch "$STATE_DIR/built"
  docker build -q --build-arg "VERSION=${version:-dev}" -t "$SERVER_IMAGE:$IMAGE_TAG" "$AJA_SRC" >/dev/null
  docker build -q -t "$OPERATOR_IMAGE:$IMAGE_TAG" "$AJA_OPERATOR_SRC" >/dev/null
fi

make_cert

if cluster_exists; then
  say "the kind cluster $NAME exists: reusing it"
else
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
    die "port $PORT on 127.0.0.1 is in use: pass --port with another port"
  fi
  say "making the kind cluster $NAME"
  sed "s/hostPort: 8443/hostPort: $PORT/" "$here/kind-config.yaml" |
    kind create cluster --name "$NAME" --config - --wait 180s
fi
k wait --for=condition=Ready node --all --timeout=180s >/dev/null

# The agent's kubeconfig names the address of the API server that aja uses inside
# the cluster. A command on your computer reaches the API server at the address
# that kind publishes. env.sh is for the terminal of the agent.
api=$(k config view --minify -o jsonpath='{.clusters[0].cluster.server}')
cat >"$STATE_DIR/env.sh" <<ENV
# Source this file in the terminal where the agent works: . $STATE_DIR/env.sh
# The agent commands (curl and aja) trust the certificate of the quick start.
export SSL_CERT_FILE=$STATE_DIR/ca.pem
export CURL_CA_BUNDLE=$STATE_DIR/ca.pem
# The address of the Kubernetes API server on your computer: kubectl --server "\$AJA_QS_API"
export AJA_QS_API=$api
ENV

if [ "$BUILD" = 1 ]; then
  say "loading the images into kind"
  kind load docker-image "$SERVER_IMAGE:$IMAGE_TAG" "$OPERATOR_IMAGE:$IMAGE_TAG" --name "$NAME"
fi

say "making the namespaces and the demo pod"
k apply -f "$here/demo.yaml" >/dev/null
k create namespace "$NS" --dry-run=client -o yaml | k apply -f - >/dev/null
k -n "$NS" create secret tls aja-tls --cert="$STATE_DIR/tls.crt" --key="$STATE_DIR/tls.key" \
  --dry-run=client -o yaml | k apply -f - >/dev/null

say "installing aja-server"
img=()
# A cluster that was made with --build keeps its local images when you run the script again.
if [ "$BUILD" = 1 ] || [ -f "$STATE_DIR/built" ]; then img=(--set "image.repository=$SERVER_IMAGE" --set "image.tag=$IMAGE_TAG"); fi
h upgrade --install aja-server "$AJA_SERVER_CHART" --namespace "$NS" \
  -f "$here/aja-server-values.yaml" \
  --set "config.public_url=https://localhost:$PORT" \
  --set config.rp_id=localhost \
  "${img[@]}" --wait --timeout 240s >/dev/null
k apply -f "$here/tls-proxy.yaml" >/dev/null
k -n "$NS" rollout status deploy/aja-tls-proxy --timeout=120s >/dev/null

# kind publishes the port a moment after the proxy is ready: wait for a real answer
# over TLS, with the CA of the script.
ready=0
for _ in $(seq 1 60); do
  if curl -fsS -o /dev/null --cacert "$STATE_DIR/ca.pem" "https://localhost:$PORT/readyz" 2>/dev/null; then ready=1; break; fi
  sleep 1
done
[ "$ready" = 1 ] || die "https://localhost:$PORT does not answer. Is another program using the port?"

# The setup link is in the server log until someone makes the first passkey.
link=""
for _ in $(seq 1 30); do
  link=$(k -n "$NS" logs deploy/aja-server -c aja-server 2>/dev/null | grep -m1 -E '^https://[^ ]+/setup\?token=' || true)
  [ -n "$link" ] && break
  sleep 1
done

say "aja-server is ready at https://localhost:$PORT"
if [ -z "$link" ]; then
  echo "A passkey exists already, so there is no setup link. Sign in at https://localhost:$PORT/signin."
  echo "Then run:  $0 --operator"
  exit 0
fi
cat <<EOF

Setup link (one use):
  $link

Next:
  1. Open the setup link in your browser. Make your first passkey.
  2. Run:  $0 --operator
  3. Follow docs/quickstart-kubernetes.md from "Enroll an agent".

Delete everything with:  $0 --delete
EOF
if ! command -v mkcert >/dev/null 2>&1; then
  echo
  echo "mkcert is not installed, so the certificate comes from a CA that only this script"
  echo "knows. A browser refuses passkeys on a page with a certificate warning. Add"
  echo "$STATE_DIR/ca.pem to the trust store of your system and browser (see the guide),"
  echo "or install mkcert, run 'mkcert -install' and start again with --delete."
fi
