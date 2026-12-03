#!/bin/sh
# check-denylist.sh: fail when a tracked file contains a string that must never be public.
#
#   DENYLIST='one,two,three' scripts/check-denylist.sh
#
# DENYLIST is a comma-separated list of strings (the Actions secret DENYLIST). Each one is
# searched, case-insensitively and as plain text, in every tracked text file and in every
# tracked file name. A hit prints the file, the line and the first 3 characters of the match,
# never the string and never the line. An empty DENYLIST (a pull request from a fork has no
# secrets) prints a notice and passes.
set -eu
cd "$(dirname "$0")/.."
if [ -z "$(printf '%s' "${DENYLIST:-}" | tr -d ' ,\n')" ]; then
  echo "check-denylist: DENYLIST is empty (no access to the secret), nothing to check"
  exit 0
fi
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
printf '%s' "$DENYLIST" | tr ',' '\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep -v '^$' >"$dir/patterns"
echo "check-denylist: $(wc -l <"$dir/patterns" | tr -d ' ') strings, $(git ls-files | wc -l | tr -d ' ') tracked files"

# Content: file, line and the matched text. -z separates the fields with NUL, so a file name
# with a colon is safe. The text of the line itself is never printed: -o prints only the match.
git grep -z -I -i -n -o -F -f "$dir/patterns" >"$dir/content" || true
# Names.
git ls-files -z | grep -z -i -F -f "$dir/patterns" >"$dir/names" || true

hits=$(
  {
    tr '\0' '\n' <"$dir/content" | awk 'NR % 3 == 1 { f = $0 } NR % 3 == 2 { n = $0 } NR % 3 == 0 { printf "%s:%s: starts with \"%s\"\n", f, n, substr($0, 1, 3) }'
    tr '\0' '\n' <"$dir/names" | grep -v '^$' | while IFS= read -r f; do echo "$f: the file name matches"; done
  } | sort -u
)
if [ -n "$hits" ]; then
  echo "$hits"
  echo "check-denylist: FAIL: $(echo "$hits" | wc -l | tr -d ' ') hit(s). The strings are not printed." >&2
  exit 1
fi
echo "check-denylist: ok"
