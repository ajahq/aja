#!/usr/bin/env bash
# verify.sh: check the Kubernetes quick start end to end on a throwaway kind
# cluster. It runs kind.sh, makes a passkey in a browser with a virtual WebAuthn
# authenticator, enrolls an agent, requests `get` and `list` on pods in the demo
# namespace, approves with the passkey, and checks the token with `kubectl auth
# can-i`. Then it waits for the grant to expire and checks that the operator
# removed what it made. It takes about 14 minutes: the shortest Kubernetes grant
# is 10 minutes. With `--end suspend` it does not wait: a person suspends the
# agent, and the same access must be gone. That takes about 4 minutes and does
# not test the expiry.
#
#   deploy/quickstart/verify.sh [--build] [--end expiry|suspend] [--keep]
#                               [--name NAME] [--port PORT]
#
#   --build   build the server and operator images from this checkout (see kind.sh)
#   --end     how the access ends: expiry (the default) or suspend
#   --keep    keep the cluster at the end (the default deletes it)
#   --name    the cluster name (default aja-qs-verify). The script deletes a
#             cluster of this name first, so use a name that no one else uses.
#   --port    the host port of the TLS proxy (default 18443)
#   SHOTS_DIR set it to a directory to get screenshots of the approval page and
#             of the Active tab (light and dark)
#
# Needs: docker, kind, helm, kubectl, curl, openssl. The browser runs in the
# Playwright container image. AJA_QS_PW_VOLUME names the Docker volume that holds
# the Playwright package (default aja-quickstart-pw). The script never changes
# ~/.kube/config: it writes its own kubeconfig into a temporary directory.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
NAME=aja-qs-verify
PORT=18443
KEEP=0
END=expiry
BUILD=()
PW_IMAGE=${AJA_QS_PW_IMAGE:-mcr.microsoft.com/playwright:v1.64.1-noble}
PW_VOLUME=${AJA_QS_PW_VOLUME:-aja-quickstart-pw}
PW_VERSION=1.64.1
TTL=10m

while [ $# -gt 0 ]; do
  case $1 in
    --build) BUILD=(--build) ;;
    --end) END=${2:-}; shift ;;
    --keep) KEEP=1 ;;
    --name) NAME=$2; shift ;;
    --port) PORT=$2; shift ;;
    -h | --help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "verify.sh: unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
case $END in
  expiry | suspend) ;;
  *) echo "verify.sh: --end must be expiry or suspend, not '$END'" >&2; exit 2 ;;
esac

WORK=$(mktemp -d "${TMPDIR:-/tmp}/aja-quickstart-verify.XXXXXX")
export KUBECONFIG=$WORK/admin.kubeconfig
export AJA_QS_DIR=$WORK/state
AJA_URL=https://localhost:$PORT
CTX=kind-$NAME
mkdir -p "$WORK/browser" "$WORK/home" "$WORK/bin"
LOG=$WORK/verify.log
BG_PIDS=()
START=$(date +%s)
T_READY=""

say() { printf '\n== %s\n' "$*"; }
ok() { printf '   ok: %s\n' "$*"; }
fail() { printf '   FAIL: %s\n' "$*" >&2; exit 1; }
elapsed() { echo $(($(date +%s) - START)); }
adm() { kubectl --context "$CTX" "$@"; }

cleanup() {
  local status=$?
  local pid
  for pid in ${BG_PIDS[@]+"${BG_PIDS[@]}"}; do kill "$pid" 2>/dev/null || true; done
  if [ "$status" -ne 0 ]; then
    echo "verify.sh: FAILED (exit $status). Work directory: $WORK" >&2
    adm -n aja-system get pods 2>&1 | sed 's/^/   /' >&2 || true
    adm -n aja-system logs deploy/aja-server -c aja-server --tail 30 2>&1 | sed 's/^/   server: /' >&2 || true
    adm -n aja-system logs deploy/aja-operator --tail 30 2>&1 | sed 's/^/   operator: /' >&2 || true
  fi
  if [ "$KEEP" = 0 ]; then
    "$here/kind.sh" --delete --name "$NAME" >/dev/null 2>&1 || true
    if [ "$status" -eq 0 ]; then rm -rf "$WORK"; fi
  else
    echo "verify.sh: kept cluster $NAME and $WORK"
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# pw runs one browser step in the Playwright container. The container shares the
# network of the host, so it reaches https://localhost:PORT.
pw() {
  docker run --rm --network host --shm-size=1g --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -e NODE_PATH=/pw/node_modules -e "AJA_URL=$AJA_URL" -e WORK_DIR=/work \
    -v "$PW_VOLUME":/pw -v "$here":/src:ro -v "$WORK/browser":/work -v "$SHOTS":/shots \
    "$PW_IMAGE" node /src/verify-browser.js "$@"
}

SHOTS=$WORK/shots
if [ -n "${SHOTS_DIR:-}" ]; then
  mkdir -p "$SHOTS_DIR"
  SHOTS=$(cd "$SHOTS_DIR" && pwd)
else
  mkdir -p "$SHOTS"
fi

say "0. Prepare the browser package"
docker run --rm -e HOME=/tmp -v "$PW_VOLUME":/pw "$PW_IMAGE" sh -c \
  "[ -d /pw/node_modules/@playwright/test ] || npm install --prefix /pw --no-audit --no-fund @playwright/test@$PW_VERSION; chmod -R a+rX /pw" >>"$LOG" 2>&1 ||
  { cat "$LOG" >&2; fail "could not prepare the Playwright package"; }
ok "playwright $PW_VERSION"

say "1. kind.sh: cluster, aja-server, TLS proxy"
"$here/kind.sh" --delete --name "$NAME" >/dev/null 2>&1 || true
"$here/kind.sh" ${BUILD[@]+"${BUILD[@]}"} --name "$NAME" --port "$PORT" 2>&1 | tee "$WORK/kind.out" | sed 's/^/   /'
T_READY=$(elapsed)
ok "aja-server ready after ${T_READY}s"
link=$(grep -m1 -E '^ *https://[^ ]+/setup\?token=' "$WORK/kind.out" | tr -d ' ')
[ -n "$link" ] || fail "no setup link in the output of kind.sh"
# shellcheck source=/dev/null
. "$AJA_QS_DIR/$NAME/env.sh"
curl -fsS -o /dev/null "$AJA_URL/signin" || fail "https://localhost:$PORT does not answer with a trusted certificate"
ok "TLS: the certificate of the proxy is trusted by curl with the CA of the script"

say "2. Browser: the first passkey"
pw setup "$link"

say "3. kind.sh --operator: install aja-operator for that passkey"
"$here/kind.sh" --operator --name "$NAME" --port "$PORT" 2>&1 | sed 's/^/   /'
T_OP=$(elapsed)
ok "aja-operator ready after ${T_OP}s"
# The keys the operator trusts must be the ones that aja exported, and the
# fingerprint must be the same in the export, in the log of the operator and in a
# computation outside both (openssl). The browser step below checks the page.
values=$AJA_QS_DIR/$NAME/trust-values.yaml
spki=$(sed -n 's/^ *public_key_spki: "\(.*\)"$/\1/p' "$values")
[ -n "$spki" ] && [ "$(printf '%s\n' "$spki" | wc -l)" = 1 ] || fail "the export has not exactly one approver key"
want="SHA256:$(printf '%s' "$spki" | tr '_-' '/+' | { base64 -d 2>/dev/null || true; } | openssl dgst -sha256 -binary | base64 | tr -d =)"
grep -qF "# \"alice\", passkey" "$values" || fail "the export has no comment for the passkey of alice"
grep -qF "$want" "$values" || fail "the fingerprint in the export is not $want"
adm -n aja-system logs deploy/aja-operator | grep -F '"approver_loaded"' | grep -F "\"fingerprint\":\"$want\"" | grep -qF '"name":"alice"' ||
  fail "the operator did not log the fingerprint $want for alice"
ok "the export, the operator log and openssl agree on the fingerprint $want"
# Before the operator exists, aja-server logs one clear error (the operator is
# installed after the passkey, which is installed after the server). It must be
# that error and no other, and it must not come again once the operator is there.
errs=$(adm -n aja-system logs deploy/aja-server -c aja-server | grep -E 'level=ERROR|"level":"ERROR"' || true)
if [ -n "$errs" ]; then
  [ "$(printf '%s\n' "$errs" | grep -c .)" = 1 ] || fail "aja-server logged more than one ERROR: $errs"
  printf '%s' "$errs" | grep -qF 'is set to operator mode, but aja-operator is not installed there' ||
    fail "aja-server logged an ERROR other than the one about the missing operator: $errs"
  printf '%s' "$errs" | grep -qF 'Install the operator or change the mode of the target' || fail "the error about the missing operator has no advice"
  ok "aja-server logged one clear error about the missing operator, before it was installed"
else
  ok "aja-server logged no ERROR"
fi

say "4. The agent: install the aja command from the server, enroll, wait for the owner"
curl -fsSL "$AJA_URL/download/install.sh" | sh -s -- "$WORK/bin" | sed 's/^/   /'
export HOME=$WORK/home
AJA=$WORK/bin/aja
"$AJA" enroll --server "$AJA_URL" --name demo-agent --label demo --wait >"$WORK/enroll.out" 2>&1 &
ENROLL_PID=$!
BG_PIDS+=("$ENROLL_PID")
# The agent must have asked before the owner can approve it.
for _ in $(seq 1 30); do grep -q 'waiting for approval' "$WORK/enroll.out" && break; sleep 1; done
grep -q 'waiting for approval' "$WORK/enroll.out" || fail "the agent did not ask to join"
pw approve-agent demo-agent
wait "$ENROLL_PID" || fail "aja enroll failed"
grep -q '^approved' "$WORK/enroll.out" || fail "the agent was not approved"
ok "demo-agent enrolled"
export AJA_TOKEN_FILE=$HOME/.aja-poc/agents/demo-agent/token

say "5. The agent requests get and list on pods in demo for $TTL"
"$AJA" rules --server "$AJA_URL" | sed 's/^/   /'
REQ_T0=$(date +%s)
"$AJA" k8s --server "$AJA_URL" --cluster quickstart --namespace demo --rule pods:get,list \
  --ttl "$TTL" --reason "read the demo pods" >"$WORK/k8s.out" 2>&1 &
K8S_PID=$!
BG_PIDS+=("$K8S_PID")
rlink=""
for _ in $(seq 1 30); do
  rlink=$(grep -m1 -E '^https://[^ ]+/r/req_' "$WORK/k8s.out" || true)
  [ -n "$rlink" ] && break
  sleep 1
done
[ -n "$rlink" ] || { cat "$WORK/k8s.out" >&2; fail "aja k8s printed no approval link"; }
ok "approval link: $rlink"

say "6. Browser: check the scope and approve with the passkey"
pw approve-request "$rlink" "${SHOTS_DIR:+/shots/approval}"
wait "$K8S_PID" || { cat "$WORK/k8s.out" >&2; fail "aja k8s failed"; }
AGENT_KUBECONFIG=$(sed -n 's/^KUBECONFIG=//p' "$WORK/k8s.out" | head -n1)
[ -f "$AGENT_KUBECONFIG" ] || fail "aja k8s wrote no kubeconfig"
T_TOKEN=$(date +%s)
ok "the agent has a kubeconfig, $((T_TOKEN - REQ_T0))s after the request"
if [ -n "${SHOTS_DIR:-}" ]; then pw shot-active /shots/active; fi

say "7. The agent uses the token: exactly the approved verbs and resources"
agent() { kubectl --kubeconfig "$AGENT_KUBECONFIG" --server "$AJA_QS_API" "$@"; }
agent get pods -n demo | sed 's/^/   /'
id=$(adm get accessgrants -o jsonpath='{.items[0].metadata.name}')
id=${id#req-}
[ -n "$id" ] || fail "no AccessGrant in the cluster"
phase=$(adm get accessgrant "req-$id" -o jsonpath='{.status.phase}')
[ "$phase" = Issued ] || fail "the AccessGrant is $phase, not Issued"
ok "AccessGrant req-$id is Issued"
sa=$(adm -n aja-identities get sa -o name | grep "$id" || true)
role=$(adm -n demo get role -o name | grep "$id" || true)
rb=$(adm -n demo get rolebinding -o name | grep "$id" || true)
{ [ -n "$sa" ] && [ -n "$role" ] && [ -n "$rb" ]; } || fail "the operator made no ServiceAccount, Role and RoleBinding"
ok "the operator made $sa, $role and $rb"
rules=$(adm -n demo get "$role" -o jsonpath='{range .rules[*]}{.apiGroups} {.resources} {.verbs}{"\n"}{end}')
[ "$rules" = '[""] ["pods"] ["get","list"]' ] || fail "the Role has more or less than pods get,list: $rules"
ok "the Role holds exactly: pods [get list]"

expect() { # expect yes|no VERB RESOURCE [-n NS]
  local want=$1 got
  shift
  got=$(agent auth can-i "$@" 2>/dev/null || true)
  printf '   kubectl auth can-i %-34s -> %s\n' "$*" "$got"
  [ "$got" = "$want" ] || fail "can-i $* gave '$got', wanted '$want'"
}
expect yes get pods -n demo
expect yes list pods -n demo
for verb in watch create update patch delete deletecollection; do expect no "$verb" pods -n demo; done
expect no get pods --subresource=log -n demo
expect no create pods --subresource=exec -n demo
expect no get secrets -n demo
expect no list configmaps -n demo
expect no get deployments.apps -n demo
expect no create rolebindings.rbac.authorization.k8s.io -n demo
expect no list pods -n default
expect no list pods -n kube-system
expect no list pods --all-namespaces
expect no get nodes
expect no '*' '*' -n demo
# The list of the namespace: the only resource besides the review APIs is pods.
listed=$(agent auth can-i --list -n demo 2>/dev/null | awk 'NR > 1 && $1 !~ /^\[/ && $1 !~ /^selfsubject/ && $1 !~ /^clustertrustbundles/ { print }' | tr -s ' ')
printf '   kubectl auth can-i --list -n demo (without the review APIs):\n      %s\n' "$listed"
[ "$listed" = 'pods [] [] [get list]' ] || fail "the permission list of the token is not exactly pods [get list]"
ok "the token may get and list pods in demo, and nothing else"

say "8. The access ends ($END): everything the operator made goes away"
expires=$(adm get accessgrant "req-$id" -o jsonpath='{.status.expiresAt}')
left=$((expires - $(date +%s)))
if [ "$END" = suspend ]; then
  pw suspend-agent demo-agent
  ends=$(date +%s)
  echo "   the agent is suspended, ${left}s before the grant expires"
else
  ends=$expires
  echo "   the grant expires in ${left}s; waiting"
fi
deadline=$((ends + 180))
gone=0
while [ "$(date +%s)" -lt "$deadline" ]; do
  left_sa=$(adm -n aja-identities get sa -o name | grep -c "$id" || true)
  left_role=$(adm -n demo get role,rolebinding -o name | grep -c "$id" || true)
  left_ag=$(adm get accessgrants -o name | grep -c "$id" || true)
  if [ "$left_sa" = 0 ] && [ "$left_role" = 0 ] && [ "$left_ag" = 0 ]; then gone=1; break; fi
  sleep 5
done
T_GONE=$(date +%s)
[ "$gone" = 1 ] || fail "after the $END: $left_sa ServiceAccount, $left_role Role or RoleBinding and $left_ag AccessGrant remain"
ok "$((T_GONE - ends))s after the $END: the ServiceAccount, Role, RoleBinding and AccessGrant are gone"
# The API server may accept a token for a few seconds more from its cache. An
# expired token gets no such time.
if [ "$END" = suspend ]; then
  [ "$T_GONE" -lt "$expires" ] || fail "the grant expired before the suspension took effect, so this run proves nothing"
  for _ in $(seq 1 30); do agent get pods -n demo >/dev/null 2>&1 || break; sleep 1; done
fi
if out=$(agent get pods -n demo 2>&1); then fail "the token still works after the $END: $out"; fi
ok "the token is refused: $(printf '%s' "$out" | head -n1)"
adm -n demo get pod hello >/dev/null || fail "the demo pod hello is gone: only access should end, not the workload"
ok "the demo pod still runs"

say "PASS"
echo "   cluster and aja-server ready:   ${T_READY}s after the start"
echo "   operator installed:             ${T_OP}s"
echo "   request to token:               $((T_TOKEN - REQ_T0))s"
echo "   $END to clean-up:            $((T_GONE - ends))s"
echo "   total:                          $(elapsed)s"
