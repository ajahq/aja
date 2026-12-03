#!/bin/sh
# tag-ci.sh <tag>: succeeds only when the `ci` workflow run of <tag> finished green on Gitea.
# The publish job calls it before it exports anything, so a tag whose CI failed, or has not
# finished, is never published. Any doubt (API error, no run found) is a refusal.
#
# Environment: GITEA_API (for example https://gitea.example.com/api/v1), GITEA_REPO
# (owner/name), GITEA_TOKEN (the job token).
set -eu

[ $# -eq 1 ] || { echo "usage: tag-ci.sh <tag>" >&2; exit 2; }
tag=$1
: "${GITEA_API:?tag-ci.sh: GITEA_API is required}"
: "${GITEA_REPO:?tag-ci.sh: GITEA_REPO is required}"
: "${GITEA_TOKEN:?tag-ci.sh: GITEA_TOKEN is required}"
sha=$(git rev-parse "refs/tags/$tag^{commit}")

curl -fsS -m 30 -H "Authorization: token $GITEA_TOKEN" \
  "$GITEA_API/repos/$GITEA_REPO/actions/runs?limit=50" |
  python3 -c '
import json, sys
tag, sha = sys.argv[1], sys.argv[2]
runs = [r for r in json.load(sys.stdin).get("workflow_runs", [])
        if r.get("head_sha") == sha and r.get("path", "").startswith("ci.yaml@refs/tags/" + tag)]
if not runs:
    sys.exit(f"tag-ci.sh: no ci run found for {tag} ({sha[:12]})")
r = max(runs, key=lambda r: r["id"])
rid, status, conclusion = r["id"], r.get("status"), r.get("conclusion")
if status != "completed" or conclusion != "success":
    sys.exit(f"tag-ci.sh: ci run {rid} for {tag} is {status}/{conclusion}, not green")
print(f"tag-ci.sh: ci run {rid} for {tag} is green")
' "$tag" "$sha"
