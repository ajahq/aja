#!/bin/sh
# Fails when a comment cites an internal task ID (such as "SEC-3B" or
# "(REL-1)"). Task IDs mean nothing to a reader of the code; comments should
# say why, not which ticket. The baseline in scripts/task-id-baseline is 0, so
# any new task ID in a comment fails. Names of standards (SHA-256, UTF-8,
# RSA-2048) are not task IDs.
set -eu
cd "$(dirname "$0")/.."
pattern='((^|[[:space:]])(//|/\*)|^[[:space:]]*\*|<!--).*\b[A-Z][A-Z0-9]{1,11}-[0-9]+[A-Z]?\b'
standards='\b(SHA|UTF|RSA|DNS|TLS|ECDSA|ES|RS|HS|AES|X|ISO|RFC)-[0-9]+\b'
found() {
  grep -rEn --include='*.go' --include='*.js' --include='*.css' --include='*.html' "$pattern" cmd internal \
    | sed -E "s/$standards/STD/g" | grep -E "$pattern" || true
}
count=$(found | wc -l | tr -d ' ')
baseline=$(cat scripts/task-id-baseline)
if [ "$count" -gt "$baseline" ]; then
  echo "task-ID comments: $count, baseline $baseline. New comments must explain why, without task IDs." >&2
  found | tail -n $((count - baseline)) >&2
  exit 1
fi
echo "task-ID comments: $count (baseline $baseline)"
