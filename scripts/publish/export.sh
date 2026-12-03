#!/bin/sh
# export.sh <tag> <outdir>
#
# Writes the files of release tag <tag> that scripts/publish/allowlist names into
# <outdir>. <outdir> must not exist or must be empty. The output depends only on the
# tag and the allowlist: the file times are the commit time of the tag.
set -eu

[ $# -eq 2 ] || { echo "usage: export.sh <tag> <outdir>" >&2; exit 2; }
tag=$1
out=$2

case "$tag" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "export.sh: '$tag' is not a release tag (vX.Y.Z)" >&2; exit 2 ;;
esac
case "$tag" in
  *[!A-Za-z0-9._-]*) echo "export.sh: '$tag' has characters that a tag name should not have" >&2; exit 2 ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
allowlist=$here/allowlist

git -C "$root" rev-parse --verify --quiet "refs/tags/$tag^{commit}" >/dev/null ||
  { echo "export.sh: tag '$tag' is not in this repository" >&2; exit 1; }

if [ -e "$out" ]; then
  [ -d "$out" ] || { echo "export.sh: $out exists and is not a directory" >&2; exit 1; }
  [ -z "$(ls -A "$out")" ] || { echo "export.sh: $out is not empty" >&2; exit 1; }
else
  mkdir -p "$out"
fi

# The top-level names in the tag, one per line.
tracked=$(mktemp)
trap 'rm -f "$tracked"' EXIT
git -C "$root" ls-tree --name-only "refs/tags/$tag" >"$tracked"

# Keep the allowlist entries that exist in the tag. A leading ./ or a trailing / is allowed.
paths=$(sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's|^\./||' -e 's|/$||' "$allowlist" |
  grep -v '^$' | LC_ALL=C sort -u | while IFS= read -r p; do
    case "$p" in
      */*|..*|*[[:space:]]*) echo "export.sh: allowlist entry '$p' must be one top-level name without spaces" >&2; exit 1 ;;
    esac
    if grep -qxF -- "$p" "$tracked"; then printf '%s\n' "$p"; fi
  done) || exit 1

[ -n "$paths" ] || { echo "export.sh: no allowlist entry exists in $tag" >&2; exit 1; }

set -f
# shellcheck disable=SC2086  # the names are single words: the loop above rejects spaces
set -- $paths
git -C "$root" archive --format=tar "refs/tags/$tag" -- "$@" | tar -x -C "$out"

count=$(find "$out" -type f | wc -l)
echo "export.sh: $tag -> $out ($count files)"
