#!/bin/sh
# Runs inside the Playwright container (started by scripts/visual-check.sh).
# Starts the previous release ("base") and the current tree ("cand") on the
# visual-check fixture, seeds both the same way, writes the reference
# screenshots from base, then compares cand with them.
#
# Expects /vc/base/aja and /vc/cand/aja, and the repository at /src.
set -u
here=/src/e2e/visual
out=$here/out
export NODE_PATH=/pw/node_modules
export AJA_VC_WORKERS=${AJA_VC_WORKERS:-4}
pw=/pw/node_modules/.bin/playwright

if [ ! -x "$pw" ]; then
  npm install --prefix /pw --no-audit --no-fund @playwright/test@1.64.1 >&2 || exit 2
fi

mkdir -p "$out"

# One server per build, each with its own state directory and port.
for inst in base cand; do
  if [ "$inst" = base ]; then port=8911; else port=8912; fi
  mkdir -p "$out/run/$inst" "$out/seed/$inst"
  # Only a build that knows ca_next_key_file can show a staged CA rotation.
  nextca=0
  grep -q ca_next_key_file "/vc/$inst/aja" && nextca=1
  AJA_VC_NEXT_CA=$nextca node "$here/prepare.js" "$out/run/$inst" "$port" || exit 2
  "/vc/$inst/aja" server --config "$out/run/$inst/config.json" >"$out/run/$inst/server.log" 2>&1 &
  echo $! >"$out/run/$inst/pid"
done
trap 'kill $(cat "$out"/run/*/pid 2>/dev/null) 2>/dev/null' EXIT

for inst in base cand; do
  if [ "$inst" = base ]; then port=8911; else port=8912; fi
  i=0
  until curl -fsS "http://localhost:$port/signin" >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -gt 200 ]; then
      echo "visual-check: $inst server did not come up:" >&2
      cat "$out/run/$inst/server.log" >&2
      exit 2
    fi
    sleep 0.1
  done
done

# The first-run setup page only exists before the owner is made, so it is
# looked at now, before the seeding. Its link is in each server's log.
setup_shoot() { # setup_shoot MODE INSTANCE PORT OUTDIR
  url=$(grep -m1 -E '^https?://[^ ]+/setup\?token=' "$out/run/$2/server.log") || return 1
  AJA_VC_PHASE=setup AJA_VC_SETUP_URL=$url AJA_VC_MODE=$1 AJA_VC_URL=http://localhost:$3 \
    AJA_VC_SEED=$out/seed/$2 AJA_VC_SNAP=$out/snapshots AJA_VC_OUT=$4 \
    "$pw" test -c "$here/playwright.config.js" >"$4.setup.log" 2>&1
}
setup_shoot baseline base 8911 "$out/base" || true
setup_shoot candidate cand 8912 "$out/cand" || true

# Seed both at the same time.
for inst in base cand; do
  if [ "$inst" = base ]; then port=8911; else port=8912; fi
  node "$here/seed.js" "http://localhost:$port" "$out/run/$inst" "/vc/$inst/aja" "$out/seed/$inst" \
    >"$out/seed/$inst.log" 2>&1 &
  eval "seed_$inst=$!"
done
rc=0
wait "$seed_base" || { echo "visual-check: seeding base failed:" >&2; cat "$out/seed/base.log" >&2; rc=2; }
wait "$seed_cand" || { echo "visual-check: seeding cand failed:" >&2; cat "$out/seed/cand.log" >&2; rc=2; }
[ "$rc" = 0 ] || exit 2

shoot() { # shoot MODE INSTANCE PORT OUTDIR
  AJA_VC_MODE=$1 AJA_VC_URL=http://localhost:$3 AJA_VC_SEED=$out/seed/$2 \
    AJA_VC_SNAP=$out/snapshots AJA_VC_OUT=$4 "$pw" test -c "$here/playwright.config.js" >"$4.log" 2>&1
}
# Reference: the base build writes the screenshots. Then the candidate is
# compared with them.
shoot baseline base 8911 "$out/base" || true
shoot candidate cand 8912 "$out/cand" || true

node "$here/summarize.js" "$out"
