#!/bin/sh
# scan.sh <dir>
#
# Two checks on an exported tree. It exits non-zero if either one finds anything.
#
# 1. gitleaks, with the rules and the allowlist of <dir>/.gitleaks.toml.
# 2. A denylist. The strings come from the environment variable PUBLISH_DENYLIST,
#    never from a file, because a file in the repository would publish the strings
#    it is meant to stop. Entries are separated by newlines or commas. Each entry is a
#    plain string (not a regular expression), matched without regard to case, in file
#    contents and in file and directory names. An entry cannot contain a comma.
#    An empty PUBLISH_DENYLIST is an error.
#
# The output names the file and line of each hit, but shows only the first 3 characters
# of the matched text, so the job log does not leak what the denylist protects.
#
# GITLEAKS_IMAGE overrides the pinned image. A gitleaks binary on PATH is used if present.
set -eu

[ $# -eq 1 ] || { echo "usage: scan.sh <dir>" >&2; exit 2; }
dir=$(cd "$1" && pwd)
GITLEAKS_IMAGE=${GITLEAKS_IMAGE:-zricethezav/gitleaks:v8.21.2}  # the version of .gitea/workflows/ci.yaml

# Check the denylist first, so a misconfigured job fails before any slow step.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
chmod 700 "$tmp"
printf '%s\n' "${PUBLISH_DENYLIST:-}" | tr ',' '\n' | tr -d '\r' |
  sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | grep -v '^$' >"$tmp/patterns" || true
if [ ! -s "$tmp/patterns" ]; then
  echo "scan.sh: PUBLISH_DENYLIST is empty. Set the Actions variable PUBLISH_DENYLIST (docs/publishing.md)." >&2
  exit 1
fi
[ -f "$dir/.gitleaks.toml" ] || { echo "scan.sh: $dir/.gitleaks.toml is missing" >&2; exit 1; }

status=0

echo "== gitleaks"
# The source is "." inside the directory: the path patterns of .gitleaks.toml are anchored
# to the root ("^testdata/..."), so an absolute --source path would make them miss.
if command -v gitleaks >/dev/null 2>&1; then
  (cd "$dir" && gitleaks detect --no-git --source . --config .gitleaks.toml --redact --no-banner) || status=1
else
  docker run --rm -v "$dir":/src:ro -w /src "$GITLEAKS_IMAGE" \
    detect --no-git --source . --config .gitleaks.toml --redact --no-banner || status=1
fi

echo "== denylist ($(wc -l <"$tmp/patterns" | tr -d ' ') entries)"
# Contents: only the matched text is printed (-o), then cut to 3 characters.
# -a reads binary files as text. The line number is that of the match.
(cd "$dir" && grep -r -a -n -i -o -F -f "$tmp/patterns" --exclude-dir=.git . || true) |
  sed 's|^\./||' >"$tmp/content-hits"
# Names of files and directories.
(cd "$dir" && find . -mindepth 1 -not -path './.git/*' | sed 's|^\./||' |
  grep -i -F -f "$tmp/patterns" || true) >"$tmp/name-hits"

nc=$(wc -l <"$tmp/content-hits" | tr -d ' ')
nn=$(wc -l <"$tmp/name-hits" | tr -d ' ')

# mask.awk: reads the patterns, then the lines to show. Any text that matches a pattern
# (in the file name or in the matched text) is cut to its first 3 characters plus ***
# (fewer when it is short), so the log does not repeat the denied string.
cat >"$tmp/mask.awk" <<'AWK'
function mask(s,    i, p, out, low, pos, m, keep) {
  low = tolower(s); out = ""
  while (length(s) > 0) {
    pos = 0; m = 0
    for (i = 1; i <= np; i++) {
      p = pats[i]; k = index(low, p)
      if (k > 0 && (pos == 0 || k < pos || (k == pos && length(p) > m))) { pos = k; m = length(p) }
    }
    if (pos == 0) { out = out s; break }
    keep = m > 3 ? 3 : m - 1
    out = out substr(s, 1, pos - 1) substr(s, pos, keep) "***"
    s = substr(s, pos + m); low = substr(low, pos + m)
  }
  return out
}
NR == FNR { if (length($0) > 0) pats[++np] = tolower($0); next }
{
  if (kind == "content" && match($0, /:[0-9]+:/)) {
    loc = substr($0, 1, RSTART + RLENGTH - 1)
    print "  " mask(loc) substr(substr($0, RSTART + RLENGTH), 1, 3) "***"
  } else if (kind == "content") print "  (unparsed hit)"
  else print "  name: " mask($0)
}
AWK
head -n 200 "$tmp/content-hits" | awk -v kind=content -f "$tmp/mask.awk" "$tmp/patterns" -
[ "$nc" -le 200 ] || echo "  ... $((nc - 200)) more hits not shown"
head -n 50 "$tmp/name-hits" | awk -v kind=name -f "$tmp/mask.awk" "$tmp/patterns" -
files=$(cut -d: -f1 "$tmp/content-hits" | sort -u | wc -l | tr -d ' ')
echo "denylist: $nc hits in $files files, $nn file or directory names"
if [ "$nc" -gt 0 ] || [ "$nn" -gt 0 ]; then
  status=1
fi

if [ "$status" -ne 0 ]; then
  echo "scan.sh: FAILED" >&2
  exit 1
fi
echo "scan.sh: clean"
