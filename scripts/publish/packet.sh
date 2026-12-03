#!/bin/sh
# packet.sh <tag> <dir>: prints the review packet for one release export, for a person to read
# before they start the publish job: what is in the export and what changed since the previous
# release tag. It changes nothing.
set -eu

[ $# -eq 2 ] || { echo "usage: packet.sh <tag> <dir>" >&2; exit 2; }
tag=$1
dir=$2
here=$(cd "$(dirname "$0")" && pwd)
paths=$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$here/allowlist")

echo "== review packet for $tag"
echo "files: $(find "$dir" -type f | wc -l | tr -d ' '), size: $(du -sh "$dir" | cut -f1)"
echo
echo "== top level"
ls -A "$dir"
echo
prev=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' "$tag^" 2>/dev/null || true)
if [ -z "$prev" ]; then
  echo "== no earlier release tag: this is the first publish, every file is new"
  exit 0
fi
echo "== changes since $prev, exported paths only"
# shellcheck disable=SC2086 # one argument per allowlist entry
git diff --stat=120 "$prev" "$tag" -- $paths | tail -n 60
echo
echo "== files added or removed since $prev"
# shellcheck disable=SC2086
git diff --name-status --diff-filter=ADR "$prev" "$tag" -- $paths
