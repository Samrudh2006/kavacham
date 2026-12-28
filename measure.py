#!/usr/bin/env python3
"""measure.py - what the TLS audit found on real hosts, and whether it repeats.

1. Real hosts.   A fixed list of 24 public hosts, audited live. Grade
                 distribution and per-check counts come from that run.
2. Determinism.  Every host is audited twice in the same run; the two results
                 have to agree on grade, score and finding set. Certificate
                 expiry is a clock value, so it is compared as a number, not
                 as a string.
3. Rubric.       The rubric ships in the tool, so the grade can be recomputed
                 from the findings by hand.

    python3 measure.py [--out results/measurement.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
HISTORY = os.path.join(HERE, "results", "history.json")
HISTORY_KEEP = 60
sys.path.insert(0, HERE)
import kavacham  # noqa: E402

HOSTS = [
    # Indian public institutions
    "keralapoliceacademy.gov.in",
    "uidai.gov.in",
    "irctc.co.in",
    "sbi.co.in",
    "nic.in",
    "india.gov.in",
    "adityauniversity.in",
    "vit.ac.in",
    # global reference points
    "github.com",
    "google.com",
    "cloudflare.com",
    "wikipedia.org",
    "mozilla.org",
    "nist.gov",
    "cisa.gov",
    "owasp.org",
    "kernel.org",
    "debian.org",
    "python.org",
    "letsencrypt.org",
    "microsoft.com",
    "amazon.in",
    "paypal.com",
    "example.org",
]


def comparable(result):
    return {
        "host": result["host"],
        "reachable": result.get("reachable"),
        "grade": result.get("grade"),
        "score": result.get("score"),
        "findings": sorted(f["check"] for f in result.get("findings", [])),
    }


def load_history():
    try:
        with open(HISTORY, encoding="utf-8") as fh:
            return json.load(fh).get("runs", [])
    except (OSError, ValueError):
        return []


def record_history(record):
    """Append this run, keep the tail, and say what changed.

    A check that fired in an earlier run and fires in none of this one is the
    failure this file exists for: the tool keeps reporting what it used to
    find, and nothing notices that the finding stopped arriving.
    """
    runs = load_history()
    runs.append(record)
    runs = runs[-HISTORY_KEEP:]
    os.makedirs(os.path.dirname(HISTORY), exist_ok=True)
    with open(HISTORY, "w", encoding="utf-8") as fh:
        json.dump({"runs": runs}, fh, indent=2)
        fh.write("\n")
    return runs


def history_report(runs, by_check):
    ever = set()
    for run in runs[:-1]:
        ever |= {k for k, v in (run.get("by_check") or {}).items() if v}
    stopped = sorted(c for c in ever if not by_check.get(c))
    per_check = {}
    for check in kavacham.RUBRIC:
        fired = [r["generated"] for r in runs if (r.get("by_check") or {}).get(check)]
        per_check[check] = {
            "runs_fired": len(fired),
            "runs": len(runs),
            "last_fired": fired[-1] if fired else None,
        }
    return {"runs": len(runs), "per_check": per_check, "stopped_firing": stopped}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results", "measurement.json"))
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--workers", type=int, default=8, help="hosts audited at the same time")
    args = ap.parse_args()

    started = time.time()

    def audit_twice(host):
        # the two passes stay independent: a cached first pass would make the
        # determinism number meaningless
        return kavacham.audit(host, 443, args.timeout), kavacham.audit(host, 443, args.timeout)

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        runs = list(pool.map(audit_twice, HOSTS))
    first = [a for a, _ in runs]
    second = [b for _, b in runs]

    pairs = [(comparable(a), comparable(b)) for a, b in zip(first, second)]
    mismatches = [{"host": a["host"], "first": a, "second": b} for a, b in pairs if a != b]
    # a grade that moves is worse than a finding that is named differently, so
    # the two are counted apart
    grade_mismatches = [m for m in mismatches
                        if (m["first"]["reachable"], m["first"]["grade"], m["first"]["score"])
                        != (m["second"]["reachable"], m["second"]["grade"], m["second"]["score"])]

    reachable = [r for r in first if r.get("reachable")]
    grades = {}
    for r in reachable:
        grades[r["grade"]] = grades.get(r["grade"], 0) + 1
    by_check = {}
    for r in reachable:
        for f in r["findings"]:
            by_check[f["check"]] = by_check.get(f["check"], 0) + 1

    legacy = [r["host"] for r in reachable if r.get("tls10_11_accepted")]
    weak = [r["host"] for r in reachable if r.get("weak_cipher_accepted")]
    no_hsts = [r["host"] for r in reachable if any(f["check"] == "NO_HSTS" for f in r["findings"])]
    expiring = [r["host"] for r in reachable if any(f["check"] in ("CERT_EXPIRING", "CERT_EXPIRED") for f in r["findings"])]
    invalid = [r["host"] for r in reachable if not r.get("chain_valid", True)]

    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": {"name": "kavacham", "version": kavacham.VERSION},
        "rubric": {k: {"points": v["points"], "title": v["title"]} for k, v in kavacham.RUBRIC.items()},
        "hosts": {
            "listed": len(HOSTS),
            "reachable": len(reachable),
            "unreachable": [r["host"] for r in first if not r.get("reachable")],
        },
        "grades": grades,
        "by_check": by_check,
        "hosts_with": {
            "legacy_tls": legacy,
            "weak_cipher": weak,
            "no_hsts": no_hsts,
            "cert_expiring": expiring,
            "chain_invalid": invalid,
        },
        "weak_probe": {
            "suites_offered": next((r.get("weak_suites_offered") for r in reachable if r.get("weak_suites_offered") is not None), None),
            "tested": any(r.get("weak_cipher_tested") for r in reachable),
            "note": "the probe offers the weak suites this interpreter's OpenSSL has; RC4 and 3DES are absent from OpenSSL 3 on Ubuntu, so they are untested rather than clean",
        },
        "determinism": {
            "hosts_compared": len(pairs),
            "mismatches": len(mismatches),
            "grade_mismatches": len(grade_mismatches),
            "finding_mismatches": len(mismatches) - len(grade_mismatches),
            "details": mismatches[:5],
        },
        "results": [
            {
                "host": r["host"],
                "grade": r.get("grade"),
                "score": r.get("score"),
                "version": r.get("version"),
                "cipher": r.get("cipher"),
                "issuer": (r.get("cert") or {}).get("issuer"),
                "days_left": (r.get("cert") or {}).get("days_left"),
                "findings": [f["check"] for f in r.get("findings", [])],
                "reachable": r.get("reachable"),
            }
            for r in first
        ],
        "elapsed_s": round(time.time() - started, 1),
    }
    runs = record_history({
        "generated": out["generated"],
        "listed": out["hosts"]["listed"],
        "reachable": out["hosts"]["reachable"],
        "grades": grades,
        "by_check": by_check,
    })
    out["history"] = history_report(runs, by_check)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)

    print(f"hosts: {len(HOSTS)} listed, {len(reachable)} reachable")
    print(f"grades: {grades}")
    print(f"legacy TLS accepted: {len(legacy)} {legacy[:6]}")
    print(f"weak cipher accepted: {len(weak)} {weak}")
    print(f"no HSTS: {len(no_hsts)}")
    print(f"cert expiring soon: {len(expiring)} {expiring}")
    print(f"determinism: {len(grade_mismatches)} grade mismatches, "
          f"{len(mismatches) - len(grade_mismatches)} finding-only mismatches across {len(pairs)} hosts audited twice")
    if out["history"]["stopped_firing"]:
        print("REGRESSION: these checks fired in an earlier run and fired on nothing here: "
              + ", ".join(out["history"]["stopped_firing"]))
    print(f"history: {out['history']['runs']} run(s) recorded in results/history.json")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
