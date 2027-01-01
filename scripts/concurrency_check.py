#!/usr/bin/env python3
"""Four audits of the same host at once must produce the same findings as two in a row.

This is the check the offline selftest cannot make: the defect it exists for was invisible
serially by construction. A fallback handshake that ran without the trust store set
`chain_valid: true` for a chain it never verified, so under load a self-signed host lost
CHAIN_INVALID and graded better - F, C, D and D from four simultaneous runs of one host.

The assertion is on the SET OF FINDINGS, not the grade: a grade can hide a changed finding,
which is exactly what happened.

    python3 scripts/concurrency_check.py                       self-signed.badssl.com, 4 at once
    python3 scripts/concurrency_check.py --host github.com --parallel 4

Exit 0 when every run agrees, 1 when they do not, 3 when the host could not be audited at all.
"""
import argparse, json, os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def audit(host):
    p = subprocess.run([sys.executable, os.path.join(ROOT, "kavacham.py"), "audit", host, "--json"],
                       capture_output=True, text=True, timeout=300)
    try:
        r = json.loads(p.stdout)["results"][0]
    except Exception:
        return None
    return {
        "grade": r.get("grade"),
        "graded": r.get("graded"),
        "not_graded_kind": r.get("not_graded_kind"),
        "findings": tuple(sorted(f.get("check") for f in (r.get("findings") or []))),
        "chain_valid": r.get("chain_valid"),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="self-signed.badssl.com")
    ap.add_argument("--parallel", type=int, default=4)
    ap.add_argument("--serial", type=int, default=2)
    args = ap.parse_args()

    serial = [audit(args.host) for _ in range(args.serial)]
    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        concurrent = list(pool.map(lambda _: audit(args.host), range(args.parallel)))

    if any(r is None for r in serial + concurrent):
        print("NOTHING TO CHECK: %s could not be audited at all" % args.host, file=sys.stderr)
        return 3

    def key(r):
        return (r["graded"], r["grade"], r["not_graded_kind"], r["findings"], r["chain_valid"])

    print("%s: %d serial, %d at once" % (args.host, len(serial), len(concurrent)))
    for label, runs in (("serial", serial), ("concurrent", concurrent)):
        for r in runs:
            print("  %-10s grade=%-5s kind=%-16s chain=%-5s findings=%s"
                  % (label, r["grade"], r["not_graded_kind"], r["chain_valid"], ",".join(r["findings"]) or "-"))

    distinct = {key(r) for r in serial + concurrent}
    if len(distinct) != 1:
        print("\nCONCURRENCY: %d different results for one host at one moment. A host must not "
              "change grade because another audit is running." % len(distinct), file=sys.stderr)
        return 1
    print("\nall %d runs agree on the findings and the grade" % (len(serial) + len(concurrent)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
