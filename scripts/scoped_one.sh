#!/bin/bash
# scoped testssl (-p -S -c -h) for the hosts named on the command line, all at once, each timed.
# Two at a time is deliberate: a scoped run is about a minute, and a single call here cannot
# outlive two of them in series.
set -u
cd /tmp/kavacham-work
run() {
  local h="$1" out="results/scoped/${h}.json"
  if [ -s "$out" ]; then echo "$h already measured"; return; fi
  local s=$(date +%s)
  timeout 95 bash /tmp/testssl/testssl.sh --quiet ${TESTSSL_FLAGS:--p -S -c -h} --jsonfile "$out" "$h" > "results/scoped/${h}.log" 2>&1
  local rc=$?
  echo "$h exit=$rc secs=$(( $(date +%s) - s ))" >> results/scoped/timings.txt
}
for h in "$@"; do run "$h" & done
wait
cat results/scoped/timings.txt
