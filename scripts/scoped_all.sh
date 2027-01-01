#!/bin/bash
# scoped testssl (-p -S -c -h) for every host in the set, one at a time, timed
set -u
cd /tmp/kavacham-work
for h in github.com example.com www.cloudflare.com expired.badssl.com self-signed.badssl.com \
         wrong.host.badssl.com tls-v1-0.badssl.com tls-v1-1.badssl.com sha1-intermediate.badssl.com \
         no-common-name.badssl.com untrusted-root.badssl.com rc4.badssl.com 3des.badssl.com; do
  out="results/scoped/${h}.json"
  [ -s "$out" ] && continue
  s=$(date +%s)
  timeout 180 bash /tmp/testssl/testssl.sh --quiet -p -S -c -h --jsonfile "$out" "$h" > "results/scoped/${h}.log" 2>&1
  rc=$?
  echo "$h exit=$rc secs=$(( $(date +%s) - s ))" >> results/scoped/timings.txt
done
echo DONE >> results/scoped/timings.txt
