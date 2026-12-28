#!/usr/bin/env python3
"""controls.py - each rubric check, proved on a host built to be wrong.

The measurement in measure.py says what real hosts look like. This says whether
a check can fire at all: badssl.com serves hosts with a known, deliberate
defect, so a check that stays silent there is broken, and the run says so. Two
hosts are the other direction: a check that fires on them is a false positive.

    python3 controls.py [--out results/controls.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kavacham  # noqa: E402

# (host, checks that must fire, why this host exists)
CONTROLS = [
    ("expired.badssl.com", ["CERT_EXPIRED"], "certificate expired in 2015"),
    ("self-signed.badssl.com", ["CHAIN_INVALID"], "chain signed by itself"),
    ("untrusted-root.badssl.com", ["CHAIN_INVALID"], "chain to a root no trust store has"),
    ("wrong.host.badssl.com", ["CHAIN_INVALID"], "certificate issued for another name"),
    ("incomplete-chain.badssl.com", ["CHAIN_INVALID"], "server sends no intermediate"),
    ("sha1.badssl.com", ["SHA1_SIGNATURE"], "leaf signed with SHA-1"),
    ("sha256.badssl.com", [], "a good SHA-256 chain: no certificate finding may fire"),
    ("github.com", [], "a host that grades A+: nothing may fire"),
]

CERT_CHECKS = {"CERT_EXPIRED", "CERT_EXPIRING", "CHAIN_INVALID", "SHA1_SIGNATURE", "WEAK_KEY"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results", "controls.json"))
    ap.add_argument("--timeout", type=int, default=8)
    args = ap.parse_args()

    started = time.time()

    def run_one(host):
        return host, kavacham.audit(host, 443, args.timeout)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = dict(pool.map(run_one, [h for h, _, _ in CONTROLS]))

    rows = []
    for host, expected, why in CONTROLS:
        result = results[host]
        fired = {f["check"] for f in result.get("findings", [])}
        if expected:
            ok = set(expected) <= fired
            detail = "fired " + ", ".join(sorted(set(expected) & fired)) if ok else "did not fire"
        else:
            # nothing expected: any certificate finding here is a false positive
            noise = sorted(fired & CERT_CHECKS)
            ok = not noise
            detail = "nothing fired" if ok else "fired " + ", ".join(noise)
        rows.append({
            "host": host,
            "why": why,
            "reachable": result.get("reachable"),
            "grade": result.get("grade"),
            "score": result.get("score"),
            "expected": expected,
            "fired": sorted(fired),
            "pass": bool(ok),
            "detail": detail,
        })

    passed = sum(1 for r in rows if r["pass"])
    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": {"name": "kavacham", "version": kavacham.VERSION},
        "passed": passed,
        "total": len(rows),
        "elapsed_s": round(time.time() - started, 1),
        "controls": rows,
        "note": "SHA1_SIGNATURE reads the leaf certificate only. A SHA-1 intermediate is not inspected, which is why sha1-intermediate.badssl.com reports CHAIN_INVALID rather than SHA1_SIGNATURE.",
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
        fh.write("\n")

    for r in rows:
        print(("pass  " if r["pass"] else "FAIL  ") + f"{r['host']:<30} {r['detail']}")
    print(f"{passed}/{len(rows)} controls pass, {out['elapsed_s']} s")
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
