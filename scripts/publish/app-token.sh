#!/bin/sh
# app-token.sh <repo>
#
# Prints a short-lived GitHub App installation token that can push to ONE repository of
# the organisation, for push.sh. No third-party action is involved: openssl signs a JWT,
# curl and jq do the rest.
#
# Environment:
#   PUBLISH_APP_ID    the numeric ID (or the client ID) of the GitHub App
#   PUBLISH_APP_KEY   the contents of the App's private key (a PEM file)
#   PUBLISH_ORG       the organisation that has the App installed. Default ajahq.
#   GITHUB_API        the API base URL. Default https://api.github.com. Tests change it.
#
# The token is limited to <repo> and to the permissions contents:write and workflows:write
# (pushing a file under .github/workflows needs the second one). It lasts one hour.
# It is printed on stdout only, with nothing else, so a caller can do
#   PUBLISH_TOKEN=$(scripts/publish/app-token.sh aja)
# Do not run this script with `sh -x`.
#
# With --jwt-only (used by the tests) it prints the signed JWT and calls no API.
set -eu

jwt_only=0
if [ "${1:-}" = "--jwt-only" ]; then jwt_only=1; shift; fi
[ $# -eq 1 ] || { echo "usage: app-token.sh [--jwt-only] <repo>" >&2; exit 2; }
repo=$1
case "$repo" in
  ''|*[!A-Za-z0-9._-]*) echo "app-token.sh: '$repo' is not a repository name" >&2; exit 2 ;;
esac
: "${PUBLISH_APP_ID:?app-token.sh: PUBLISH_APP_ID is required}"
: "${PUBLISH_APP_KEY:?app-token.sh: PUBLISH_APP_KEY is required}"
org=${PUBLISH_ORG:-ajahq}
api=${GITHUB_API:-https://api.github.com}
case "$PUBLISH_APP_ID" in *[!A-Za-z0-9_]*) echo "app-token.sh: PUBLISH_APP_ID has odd characters" >&2; exit 2 ;; esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
chmod 700 "$tmp"
# A secret in a CI variable may have lost its trailing newline or gained CRs.
printf '%s\n' "$PUBLISH_APP_KEY" | tr -d '\r' >"$tmp/key.pem"
chmod 600 "$tmp/key.pem"

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# JWT, RS256. iat is 60 seconds in the past to allow for clock drift. GitHub allows
# exp at most 10 minutes ahead.
now=$(date +%s)
header=$(printf '{"alg":"RS256","typ":"JWT"}' | b64url)
claims=$(printf '{"iat":%s,"exp":%s,"iss":"%s"}' "$((now - 60))" "$((now + 540))" "$PUBLISH_APP_ID" | b64url)
sig=$(printf '%s.%s' "$header" "$claims" | openssl dgst -sha256 -sign "$tmp/key.pem" | b64url) ||
  { echo "app-token.sh: cannot sign with PUBLISH_APP_KEY (is it an RSA private key in PEM form?)" >&2; exit 1; }
[ -n "$sig" ] || { echo "app-token.sh: empty signature" >&2; exit 1; }
jwt=$header.$claims.$sig

if [ "$jwt_only" -eq 1 ]; then printf '%s\n' "$jwt"; exit 0; fi

# The curl config file keeps the JWT out of the command line.
printf 'header = "Authorization: Bearer %s"\n' "$jwt" >"$tmp/curl.conf"

call() { # call <method> <path> [body]: prints the body, fails on an HTTP error
  if [ $# -eq 3 ]; then
    printf '%s' "$3" >"$tmp/body"
    set -- "$1" "$2" --data-binary "@$tmp/body"
  fi
  method=$1; path=$2; shift 2
  code=$(curl -sS -o "$tmp/resp" -w '%{http_code}' --max-time 30 -K "$tmp/curl.conf" \
    -X "$method" -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' \
    -H 'Content-Type: application/json' "$@" "$api$path") ||
    { echo "app-token.sh: $method $path: no response" >&2; return 1; }
  case "$code" in
    2??) cat "$tmp/resp" ;;
    *) echo "app-token.sh: $method $path: HTTP $code: $(jq -r '.message // empty' "$tmp/resp" 2>/dev/null)" >&2; return 1 ;;
  esac
}

id=$(call GET "/orgs/$org/installation" | jq -r '.id // empty')
[ -n "$id" ] || { echo "app-token.sh: the App is not installed on $org" >&2; exit 1; }

body=$(jq -cn --arg r "$repo" '{repositories: [$r], permissions: {contents: "write", workflows: "write"}}')
token=$(call POST "/app/installations/$id/access_tokens" "$body" | jq -r '.token // empty')
[ -n "$token" ] || { echo "app-token.sh: no token in the response" >&2; exit 1; }
printf '%s\n' "$token"
