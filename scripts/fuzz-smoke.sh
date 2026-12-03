#!/bin/sh
# fuzz-smoke.sh: run every `func Fuzz*` in cmd/, internal/ and operator/ for FUZZTIME
# (default 20s), four targets at a time. CI runs it on every pull request.
#
# A fuzz run that failed only because the fuzz engine missed its own deadline (a loaded
# runner) and wrote no new corpus file is run once more. Every other failure fails the script.
# scripts/fuzz_smoke_test.go tests this logic with a stub `go`.
#
#   scripts/fuzz-smoke.sh              all targets
#   scripts/fuzz-smoke.sh PKG NAME     one target (this is how the script calls itself)
set -eu
FUZZTIME=${FUZZTIME:-20s}
export FUZZTIME

if [ $# -eq 2 ]; then
  pkg=$1
  name=$2
  fuzzdir="${pkg}/testdata/fuzz"
  echo "fuzzing ${name} in ${pkg}"
  log=$(mktemp)
  run_fuzz() {
    go test -run='^$' -fuzz="^${name}\$" -fuzztime="${FUZZTIME}" -parallel=2 "${pkg}"
  }
  before=$(find "${fuzzdir}" -type f 2>/dev/null | sort)
  if run_fuzz >"${log}" 2>&1; then
    status=0
  else
    status=$?
  fi
  if [ "${status}" -ne 0 ]; then
    after=$(find "${fuzzdir}" -type f 2>/dev/null | sort)
    if grep -q 'context deadline exceeded' "${log}" && [ "${before}" = "${after}" ]; then
      cat "${log}"
      echo "fuzzing ${name} in ${pkg}: the fuzz engine missed its deadline, retrying once"
      if run_fuzz >"${log}" 2>&1; then
        status=0
      else
        status=$?
      fi
    fi
  fi
  cat "${log}"
  rm -f "${log}"
  [ "${status}" -eq 0 ] || exit 1
  exit 0
fi

self=$0
status=0
grep -rHo --include=*_test.go 'func Fuzz[A-Za-z0-9_]*' cmd internal operator | sort -u | while IFS=: read -r file fn; do
  echo "./$(dirname "$file") ${fn#func }"
done | xargs -L1 -P4 sh "${self}" || status=1
exit "${status}"
