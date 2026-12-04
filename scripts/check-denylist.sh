#!/bin/sh
# check-denylist.sh: fail when a tracked file contains a string that must never be public.
#
#   DENYLIST='one,two,three' scripts/check-denylist.sh
#
# DENYLIST is a comma-separated list of strings (the Actions secret DENYLIST). Each one is
# searched, case-insensitively and as plain text, in every tracked text file and in every
# tracked file name. A hit prints the file, the line and the number of the string in the
# list, never the string or the line. A file name that holds a string is not printed either.
#
# An empty DENYLIST fails, so a renamed or deleted secret cannot turn the check off. The
# exception is a pull request from a fork or from Dependabot, which cannot read Actions
# secrets: CI sets NO_SECRETS=true and the check passes with a notice. The same check runs
# again on main after the merge.
set -eu
cd "$(dirname "$0")/.."
exec python3 - <<'EOF'
import os, subprocess, sys

entries = [e.strip().lower() for e in os.environ.get("DENYLIST", "").split(",") if e.strip()]
if not entries:
    if os.environ.get("NO_SECRETS") == "true":
        print("check-denylist: pull request from a fork or Dependabot, the secret is not available: skipped")
        sys.exit(0)
    sys.exit("check-denylist: FAIL: DENYLIST is empty. Set the Actions secret DENYLIST.")

names = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True).stdout
names = [n.decode("utf-8", "surrogateescape") for n in names.split(b"\0") if n]
print(f"check-denylist: {len(entries)} strings, {len(names)} tracked files")


def matches(text):
    t = text.lower()
    return [i + 1 for i, e in enumerate(entries) if e in t]


hits = []
for name in names:
    bad_name = matches(name)
    shown = "(a file whose name matches)" if bad_name else name
    for n in bad_name:
        hits.append(f"{shown}: the file name holds string {n}")
    try:
        with open(name, "rb") as f:
            data = f.read()
    except OSError:
        continue
    if b"\0" in data[:8192]:
        continue  # binary, as git grep -I
    for lineno, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
        for n in matches(line):
            hits.append(f"{shown}:{lineno}: string {n}")

if hits:
    print("\n".join(sorted(set(hits))))
    sys.exit(f"check-denylist: FAIL: {len(set(hits))} hit(s). The strings are not printed.")
print("check-denylist: ok")
EOF
