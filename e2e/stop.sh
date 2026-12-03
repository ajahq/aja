#!/bin/sh
# Stops the server that e2e/start.sh started.
here=$(cd "$(dirname "$0")" && pwd)
pidfile="$here/.run/pid"
if [ -f "$pidfile" ]; then
  kill "$(cat "$pidfile")" 2>/dev/null || true
  rm -f "$pidfile"
fi
