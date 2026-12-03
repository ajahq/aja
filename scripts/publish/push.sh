#!/bin/sh
# push.sh <tag> <dir>
#
# Publishes the exported tree <dir> as ONE new commit "aja <tag>" on branch main of the
# public repository, with the annotated tag <tag>. The history of the public repository
# is one commit for each release. The first publish (an empty remote) starts an orphan main.
# Nothing is forced: it refuses if the tag already exists on the remote.
#
# Environment:
#   PUBLISH_TOKEN         a GitHub App installation token (scripts/publish/app-token.sh).
#                         Required for an https remote. It is sent in an HTTP header
#                         that git reads from its environment, so it is not in .git/config
#                         and not in any command line.
#   PUBLISH_AUTHOR_NAME, PUBLISH_AUTHOR_EMAIL   author and committer of the commit. Required.
#   PUBLISH_REMOTE        the remote. Default https://github.com/ajahq/aja.git. A path or
#                         file:// URL of a bare repository works for tests.
set -eu

[ $# -eq 2 ] || { echo "usage: push.sh <tag> <dir>" >&2; exit 2; }
tag=$1
src=$2
remote=${PUBLISH_REMOTE:-https://github.com/ajahq/aja.git}

case "$tag" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "push.sh: '$tag' is not a release tag (vX.Y.Z)" >&2; exit 2 ;;
esac
case "$tag" in
  *[!A-Za-z0-9._-]*) echo "push.sh: '$tag' has characters that a tag name should not have" >&2; exit 2 ;;
esac
[ -d "$src" ] && [ -n "$(ls -A "$src")" ] || { echo "push.sh: $src is not a non-empty directory" >&2; exit 1; }
[ ! -e "$src/.git" ] || { echo "push.sh: $src has a .git: it is not an export" >&2; exit 1; }
: "${PUBLISH_AUTHOR_NAME:?push.sh: PUBLISH_AUTHOR_NAME is required}"
: "${PUBLISH_AUTHOR_EMAIL:?push.sh: PUBLISH_AUTHOR_EMAIL is required}"
# The public commits carry the maintainer's GitHub noreply address, never a real one.
if ! printf '%s\n' "$PUBLISH_AUTHOR_EMAIL" | grep -Eqx '[0-9]+\+[A-Za-z0-9-]+@users\.noreply\.github\.com'; then
  echo "push.sh: PUBLISH_AUTHOR_EMAIL must be a GitHub noreply address (ID+name@users.noreply.github.com)" >&2
  exit 1
fi
src=$(cd "$src" && pwd)

# Git reads configuration from the environment: nothing from this machine applies,
# and the token header goes in through GIT_CONFIG_*, not through the command line.
export GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_GLOBAL
case "$remote" in
  https://*)
    [ -n "${PUBLISH_TOKEN:-}" ] || { echo "push.sh: PUBLISH_TOKEN is required for an https remote" >&2; exit 1; }
    basic=$(printf 'x-access-token:%s' "$PUBLISH_TOKEN" | base64 | tr -d '\n')
    export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraHeader
    GIT_CONFIG_VALUE_0="Authorization: Basic $basic"
    export GIT_CONFIG_VALUE_0
    ;;
  git@*|ssh://*) echo "push.sh: ssh remotes are not supported (use https and PUBLISH_TOKEN)" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GIT_AUTHOR_NAME="$PUBLISH_AUTHOR_NAME" GIT_AUTHOR_EMAIL="$PUBLISH_AUTHOR_EMAIL"
export GIT_COMMITTER_NAME="$PUBLISH_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$PUBLISH_AUTHOR_EMAIL"

# Refs of the remote. A failure here (bad token, no repository) stops the job.
refs=$(git ls-remote "$remote") || { echo "push.sh: cannot read the remote" >&2; exit 1; }
if printf '%s\n' "$refs" | grep -q "[[:space:]]refs/tags/$tag\$"; then
  echo "push.sh: tag $tag already exists on the remote. Nothing was pushed." >&2
  exit 1
fi

git -C "$work" init -q -b main
git -C "$work" remote add origin "$remote"
if printf '%s\n' "$refs" | grep -q '[[:space:]]refs/heads/main$'; then
  git -C "$work" fetch -q --no-tags origin main
  git -C "$work" reset -q --hard FETCH_HEAD
  # Replace the working tree: remove every tracked file, then copy the export in.
  git -C "$work" rm -rq --ignore-unmatch . 2>/dev/null || true
  find "$work" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
elif [ -n "$refs" ]; then
  echo "push.sh: the remote has refs but no main branch. Refusing." >&2
  exit 1
else
  echo "push.sh: the remote is empty: the first publish starts a new main"
fi

cp -a "$src/." "$work/"
git -C "$work" add -A -f
git -C "$work" \
  -c core.hooksPath=/dev/null -c commit.gpgsign=false -c tag.gpgsign=false \
  commit -q --allow-empty -m "aja $tag"
git -C "$work" -c core.hooksPath=/dev/null -c tag.gpgsign=false tag -a "$tag" -m "aja $tag"

git -C "$work" push --atomic origin "refs/heads/main:refs/heads/main" "refs/tags/$tag:refs/tags/$tag"
echo "push.sh: published $tag as $(git -C "$work" rev-parse --short HEAD)"
