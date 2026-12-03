#!/bin/sh
# Builds the aja server, writes a throwaway configuration and policy under
# e2e/.run, starts the server on 127.0.0.1:8899 and waits until /healthz
# answers. The server keeps running in the background; e2e/stop.sh ends it.
#
# AJA_E2E_BIN: use this prebuilt binary instead of building one.
# AJA_E2E_ASSISTANT_TOKEN: the bearer token of the configured agent.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
run="$here/.run"

"$here/stop.sh" >/dev/null 2>&1 || true
rm -rf "$run" "$here/.auth"
mkdir -p "$run"

bin=${AJA_E2E_BIN:-}
if [ -z "$bin" ]; then
  bin="$run/aja"
  (cd "$repo" && CGO_ENABLED=0 GOFLAGS=-mod=vendor go build -o "$bin" ./cmd/aja)
fi

node "$here/fixtures/prepare.js" "$run" "${AJA_E2E_ASSISTANT_TOKEN:-e2e-assistant-token}"

"$bin" server --config "$run/config.json" >"$run/server.log" 2>&1 &
echo $! >"$run/pid"

i=0
until curl -fsS http://localhost:8899/signin >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -gt 100 ] || ! kill -0 "$(cat "$run/pid")" 2>/dev/null; then
    echo "aja did not come up:" >&2
    cat "$run/server.log" >&2
    exit 1
  fi
  # Poll the sign-in page again shortly; this is start-up polling in a
  # shell script, not a test wait.
  sleep 0.1
done
echo "aja is up (pid $(cat "$run/pid"), log $run/server.log)"
