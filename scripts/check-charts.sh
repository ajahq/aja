#!/bin/sh
# check-charts.sh: lint and render both Helm charts, and check what a bad render must say.
# CI runs it in the `charts` job. Needs helm and python3. Run it from anywhere.
#
#   scripts/check-charts.sh
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp)
trap 'rm -f "$out"' EXIT
fail() { echo "check-charts: FAIL: $*" >&2; exit 1; }

# must_fail DESCRIPTION MESSAGE helm-args...: the render must fail and the output must name MESSAGE.
must_fail() {
  what=$1 msg=$2
  shift 2
  if helm template t "$@" >"$out" 2>&1; then fail "$what must fail"; fi
  grep -q -- "$msg" "$out" || { cat "$out" >&2; fail "$what: the message does not say '$msg'"; }
}
# must_have / must_lack PATTERN: look in the last render.
must_have() { grep -q -- "$1" "$out" || fail "the render has no '$1'"; }
must_lack() { if grep -q -- "$1" "$out"; then fail "the render has '$1' ($2)"; fi; }

echo "== aja-server"
for v in minimal full aws; do
  helm lint charts/aja-server -f charts/aja-server/ci/values-$v.yaml
  helm template t charts/aja-server -f charts/aja-server/ci/values-$v.yaml >/dev/null
done
python3 - <<'PY'
import re, sys
readme = open("charts/aja-server/README.md").read()
keys = re.findall(r"^([A-Za-z][A-Za-z0-9_]*):", open("charts/aja-server/values.yaml").read(), re.M)
missing = [k for k in keys if not re.search(r"`" + k + r"[`.]", readme)]
if missing:
    sys.exit("check-charts: README values table misses: " + ", ".join(missing))
PY

echo "== aja-operator"
C=charts/aja-operator
F=$C/ci/full-values.yaml
helm lint $C -f $F
helm template t $C -f $F >/dev/null
must_fail "a bare render" "trust.cluster is required" $C
must_fail "a render with zero approvers" "trust.required_approvals is 1 but trust.approvers has 0 distinct approvers" $C -f $F --set 'trust.approvers=null'
must_fail "a render with too few approvers" "trust.required_approvals is 2 but trust.approvers has 1 distinct approvers" $C -f $F --set trust.required_approvals=2
must_fail "a render without api_server" "trust.api_server is required" $C -f $F --set trust.api_server=
must_fail "an approver without a name" "" $C -f $F --set 'trust.approvers[0].name='
# Identity namespace lockdown and client token defaults.
# Default: namespace created with PSA restricted, quota present, no long-lived token Secret.
helm template t $C -f $F >"$out"
must_have "pod-security.kubernetes.io/enforce: restricted"
must_have "name: aja-identities-no-pods"
must_lack "kubernetes.io/service-account-token" "the token Secret must be off by default"
# Existing namespace (not created): the quota is still rendered, the Namespace is not.
helm template t $C -f $F --set createIdentityNamespace=false >"$out"
must_have "name: aja-identities-no-pods"
must_lack "kind: Namespace" "the Namespace must not render"
# Lockdown off and namespace not created: no quota.
helm template t $C -f $F --set createIdentityNamespace=false --set identityNamespace.lockdown=false >"$out"
must_lack "aja-identities-no-pods" "the quota must not render"
# Token Secret only on request.
helm template t $C -f $F --set client.serviceAccount.createTokenSecret=true >"$out"
must_have "kubernetes.io/service-account-token"
# Image by digest.
helm template t $C -f $F --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 >"$out"
must_have "aja-operator@sha256:0000"
echo "check-charts: ok"
