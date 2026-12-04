#!/bin/sh
# check.sh — shared aja check runner for agents and the release flow.
#
#   check.sh quick [-run REGEX] [pkg ...]   iterate: gofmt (changed files), vet + test of the
#                                           changed packages (or the ones given). No race. Fast.
#   check.sh race  [pkg ...]                race -count=1 on the changed packages (or given).
#   check.sh full                           the house gate: gofmt, vet, go test ./..., race x2.
#   check.sh e2e                            Playwright suite exactly as CI's e2e job.
#   check.sh lint                           check-task-ids, staticcheck, eslint, prettier.
#
# Run from the repo/worktree root. Build cache and npm cache persist in docker volumes, and
# files are written as the calling user (no root-owned leftovers). `full` and `e2e` take a
# host-wide lock so only one heavy run uses the 4 CPUs at a time; `quick`/`race` don't wait.
set -eu
mode=${1:-quick}; [ $# -gt 0 ] && shift
LOCK=${AJA_CHECK_LOCK:-${XDG_RUNTIME_DIR:-$HOME/.cache}/aja-check.lock}
U="$(id -u):$(id -g)"
CACHE=${AJA_CACHE:-$HOME/.cache/aja-check}; mkdir -p "$CACHE/build" "$CACHE/mod"
GOC="-v $CACHE/build:/gocache -e GOCACHE=/gocache -v $CACHE/mod:/gomod -e GOMODCACHE=/gomod -e HOME=/tmp"
gorun() {
  docker run --rm --user "$U" $GOC -v "$PWD":/src -v /usr/bin/node:/usr/bin/node:ro -w /src golang:1.26 "$@"
}
base=${AJA_BASE:-$(git merge-base HEAD origin/main 2>/dev/null || git rev-parse HEAD~1)}

changed_pkgs() {
  { git diff --name-only "$base" -- '*.go' '*.js' '*.html' '*.md' '*.css'; git ls-files -o --exclude-standard; } \
    | grep -E "^(cmd|internal|operator|charts|tools|deploy)/" | xargs -r -n1 dirname | sort -u \
    | while read -r d; do while [ "$d" != . ] && ! ls "$d"/*.go >/dev/null 2>&1; do d=$(dirname "$d"); done; [ "$d" != . ] && echo "./$d"; done | sort -u
}
heavy() { echo "check.sh: waiting for the heavy-run lock..." >&2; mkdir -p "$(dirname "$LOCK")"; exec 9>"$LOCK"; flock 9; echo "check.sh: lock held" >&2; }
t0=$(date +%s); trap 'echo "check.sh $mode: $(( $(date +%s) - t0 ))s" >&2' EXIT

case "$mode" in
quick)
  RUNRE=""; if [ "${1:-}" = "-run" ]; then RUNRE=$2; shift 2; fi
  pkgs=$(echo ${*:-$(changed_pkgs)} | tr '\n' ' '); [ -n "$pkgs" ] || { echo "no changed Go packages"; exit 0; }
  files=$( { git diff --name-only "$base" -- '*.go'; git ls-files -o --exclude-standard -- '*.go'; } | tr '\n' ' ')
  echo "pkgs: $pkgs"
  docker run --rm --user "$U" $GOC -e "RUNRE=$RUNRE" -e "PKGS=$pkgs" -e "FILES=$files" -v "$PWD":/src -v /usr/bin/node:/usr/bin/node:ro -w /src golang:1.26 sh -c '
    set -e; f=$(ls $FILES 2>/dev/null | xargs -r gofmt -l); test -z "$f" || { echo "gofmt: $f"; exit 1; }
    go vet $PKGS; if [ -n "$RUNRE" ]; then go test -p 2 -run "$RUNRE" $PKGS; else go test -p 2 $PKGS; fi' ;;
race)
  pkgs=$(echo ${*:-$(changed_pkgs)} | tr '\n' ' ')
  gorun go test -race -count=1 -p 2 $pkgs ;;
full)
  heavy
  gorun sh -c 'test -z "$(gofmt -l cmd internal operator charts e2e tools deploy)" && go vet ./... && go test ./... && go test -race -count=2 ./internal/server/ ./internal/client/ ./internal/connector/... ./internal/par/ ./operator/...' ;;
e2e)
  heavy
  docker run --rm --user "$U" $GOC -v "$PWD":/src -w /src -e CGO_ENABLED=0 golang:1.26 \
    go build -buildvcs=false -o e2e/bin/aja ./cmd/aja
  docker run --rm --shm-size=1g --user "$U" -e HOME=/tmp -v aja-local-pw:/pw -v "$PWD":/src -w /src \
    -e CI=true -e AJA_E2E_BIN=/src/e2e/bin/aja mcr.microsoft.com/playwright:v1.64.1-noble sh -c '
      set -e
      [ -x /pw/node_modules/.bin/playwright ] || npm install --prefix /pw --no-audit --no-fund @playwright/test@1.64.1
      export NODE_PATH=/pw/node_modules
      e2e/start.sh
      /pw/node_modules/.bin/playwright test -c e2e/playwright.config.js' ;;
lint)
  scripts/check-task-ids.sh
  docker run --rm --user "$U" $GOC -e GOPATH=/gocache/gopath -v "$PWD":/src -w /src golang:1.26 sh -c '
    set -e; sc=/gocache/gopath/bin/staticcheck
    [ -x $sc ] || GOFLAGS= go install honnef.co/go/tools/cmd/staticcheck@2025.1.1
    $sc ./...'
  npx -y eslint@9.17.0 . && npx -y prettier@3.4.2 --check internal/server/static ;;
*) echo "usage: check.sh quick|race|full|e2e|lint" >&2; exit 2 ;;
esac
