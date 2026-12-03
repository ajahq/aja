#!/bin/sh
# visual-check.sh [BASE_REF] — a fast look at every page, with no person and no LLM.
#
# Builds the aja server at BASE_REF (default: the newest v* tag) and the current
# tree (HEAD plus uncommitted changes), starts both on the same seeded state,
# takes full-page screenshots of the main pages at 1280 and 375 px wide, light
# and dark, and compares the current tree with BASE_REF. It also runs axe, and
# looks for horizontal scroll and console errors in the current tree.
# Exit status 0 only if everything is clean. Output: e2e/visual/out/.
# Needs Docker; it needs the network for Go modules and images that are not there yet.
# See docs/ci.md ("Visual and accessibility check").
#
#   AJA_VISUAL_CACHE   where built base binaries are kept (default ~/.cache/aja-visual)
#   AJA_VISUAL_WORKERS parallel browsers (default 4)
set -eu
cd "$(git rev-parse --show-toplevel)"
t0=$(date +%s)
U="$(id -u):$(id -g)"
CACHE=${AJA_CACHE:-$HOME/.cache/aja-check}; mkdir -p "$CACHE/build" "$CACHE/mod"
GOC="-v $CACHE/build:/gocache -e GOCACHE=/gocache -v $CACHE/mod:/gomod -e GOMODCACHE=/gomod -e HOME=/tmp"
LOCK=${AJA_CHECK_LOCK:-${XDG_RUNTIME_DIR:-$HOME/.cache}/aja-check.lock}
cache=${AJA_VISUAL_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/aja-visual}
out=e2e/visual/out

ref=${1:-$(git tag --list 'v*' --sort=-v:refname | head -n1)}
[ -n "$ref" ] || { echo "visual-check: no BASE_REF given and no v* tag found" >&2; exit 2; }
sha=$(git rev-parse --verify --quiet "$ref^{commit}") || { echo "visual-check: unknown ref $ref" >&2; exit 2; }
echo "visual-check: base $ref ($(echo "$sha" | cut -c1-9)), candidate $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- . 2>/dev/null || echo ' + uncommitted changes')"

mkdir -p "$(dirname "$LOCK")"
exec 9>"$LOCK"
flock 9

gobuild() { # gobuild SRC_DIR OUT_DIR
  docker run --rm --user "$U" $GOC -v "$1":/src -v "$2":/out -w /src \
    -e CGO_ENABLED=0 golang:1.26 go build -buildvcs=false -o /out/aja ./cmd/aja
}

rm -rf "$out"
mkdir -p "$out/bin/cand" "$out/bin/base" "$cache"
repo=$PWD
base_bin="$cache/aja-$sha"

# Build both binaries at the same time. The base build is kept by commit.
pids=""
if [ ! -x "$base_bin/aja" ]; then
  (
    src=$(mktemp -d "$cache/src.XXXXXX")
    trap 'rm -rf "$src"' EXIT
    git archive "$sha" | tar -x -C "$src"
    mkdir -p "$base_bin.tmp"
    gobuild "$src" "$base_bin.tmp"
    rm -rf "$base_bin" && mv "$base_bin.tmp" "$base_bin"
  ) &
  pids="$!"
  echo "visual-check: building base (not cached)"
else
  echo "visual-check: base build cached"
fi
gobuild "$repo" "$repo/$out/bin/cand" &
pids="$pids $!"
for p in $pids; do wait "$p" || { echo "visual-check: build failed" >&2; exit 2; }; done
cp "$base_bin/aja" "$out/bin/base/aja"
t1=$(date +%s)
echo "visual-check: builds ready after $((t1 - t0))s"

rc=0
docker run --rm --shm-size=1g --user "$U" -e HOME=/tmp -e "AJA_VC_WORKERS=${AJA_VISUAL_WORKERS:-4}" \
  -v aja-local-pw:/pw -v "$repo":/src \
  -v "$repo/$out/bin/base":/vc/base:ro -v "$repo/$out/bin/cand":/vc/cand:ro \
  -w /src mcr.microsoft.com/playwright:v1.64.1-noble sh /src/e2e/visual/run.sh || rc=$?
echo "visual-check: $(( $(date +%s) - t0 ))s in all"
exit "$rc"
