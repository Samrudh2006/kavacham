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
    # "nic.in" has no DNS record at all; www.nic.in is the name that answers.
    # Keeping a name that never resolves made one slot of the fixed set a
    # permanent "did not answer" that said nothing about anyone's TLS.
    "www.nic.in",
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


GRADE_ORDER = ["F", "D", "C", "B", "A", "A+"]


def not_resolves(result):
    """Did this host fail because the name itself does not exist?"""
    reason = str(result.get("error") or result.get("not_graded") or "").lower()
    return any(marker in reason for marker in
               ("name or service not known", "nodename nor servname", "temporary failure in name resolution",
                "no address associated with hostname"))


def host_changes(previous, current):
    """What moved since the previous run, per host.

    A check that stops firing is one signal; a host whose grade drops is the
    other. Both mean the same thing - something changed and nobody said so.

    A dropped host is not a host that recovered. The two runs may not measure the
    same names, so a host can only come back if it was in both sets; a name that
    left the list is reported as dropped. Getting that wrong once made a name with
    no DNS record look like a host that had started answering.
    """
    if not previous or not previous.get("hosts"):
        return {"compared_with": None, "changed": [], "newly_unreachable": [], "newly_reachable": [],
                "added": [], "dropped": []}
    before = previous.get("hosts") or {}
    changed = []
    for host, grade in current.items():
        old = before.get(host)
        if old and old != grade:
            worse = GRADE_ORDER.index(grade) < GRADE_ORDER.index(old) if grade in GRADE_ORDER and old in GRADE_ORDER else None
            changed.append({"host": host, "before": old, "after": grade, "worse": worse})
    was_unreachable = set(previous.get("unreachable") or [])
    now_unreachable = set(current.get("_unreachable") or [])
    answered_now = set(k for k in current if not k.startswith("_"))
    # the two runs may not measure the same set: a name can be replaced in the
    # list. Only a host present in both sets can have "come back" or "stopped
    # answering"; a host that left the list is reported as leaving it, because
    # calling that a recovery would be a statement about the host that the
    # measurement never made.
    previous_set = set(before) | was_unreachable
    current_set = answered_now | now_unreachable
    return {
        "compared_with": previous.get("generated"),
        "changed": changed,
        "newly_unreachable": sorted((now_unreachable & previous_set) - was_unreachable),
        "newly_reachable": sorted((was_unreachable & answered_now) - now_unreachable),
        "added": sorted(current_set - previous_set),
        "dropped": sorted(previous_set - current_set),
    }


def history_report(runs, by_check, current_hosts=None):
    ever = set()
    for run in runs[:-1]:
        ever |= {k for k, v in (run.get("by_check") or {}).items() if v}
    stopped = sorted(c for c in ever if not by_check.get(c))

    # A check that fires on one flaky host and not on the next run is not a
    # regression: paypal.com alternates its HSTS header, so HSTS_INCONSISTENT
    # comes and goes. A regression is a check that fired on every one of the
    # last few runs and fires on nothing now.
    recent = runs[-4:-1]
    regression = []
    for check in kavacham.RUBRIC:
        if by_check.get(check):
            continue
        if len(recent) >= 2 and all((r.get("by_check") or {}).get(check) for r in recent):
            regression.append(check)
    per_check = {}
    for check in kavacham.RUBRIC:
        fired = [r["generated"] for r in runs if (r.get("by_check") or {}).get(check)]
        per_check[check] = {
            "runs_fired": len(fired),
            "runs": len(runs),
            "last_fired": fired[-1] if fired else None,
        }
    report = {"runs": len(runs), "per_check": per_check,
              "stopped_firing": stopped, "regression": regression}
    if current_hosts is not None:
        report["host_changes"] = host_changes(runs[-2] if len(runs) > 1 else None, current_hosts)
    return report


def selfcheck():
    """The regression detector is a check too, so it gets a control of its own."""
    previous = {"generated": "run-1", "hosts": {"a.example": "A+", "b.example": "B"}, "unreachable": ["x.example"]}
    current = {"a.example": "B", "b.example": "B", "x.example": "A", "_unreachable": []}
    got = host_changes(previous, current)
    failures = 0
    total = 0

    def check(name, condition, detail=""):
        nonlocal failures, total
        total += 1
        if condition:
            print("ok   " + name)
        else:
            failures += 1
            print("FAIL " + name + (f" ({detail})" if detail else ""))

    check("a dropped grade is reported as a change",
          got["changed"] == [{"host": "a.example", "before": "A+", "after": "B", "worse": True}], str(got["changed"]))
    check("a host that came back is reported",
          got["newly_reachable"] == ["x.example"], str(got["newly_reachable"]))
    stopped = host_changes({"generated": "run-1", "hosts": {"a.example": "A+", "b.example": "B"}, "unreachable": []},
                           {"a.example": "A+", "_unreachable": ["b.example"]})
    check("a host that stopped answering is reported",
          stopped["newly_unreachable"] == ["b.example"], str(stopped["newly_unreachable"]))
    # the case this came from: nic.in left the list and www.nic.in joined it, and
    # the old code called that "nic.in is newly reachable", which was never measured
    swapped = host_changes({"generated": "run-1", "hosts": {"a.example": "A+"}, "unreachable": ["nic.in"]},
                           {"a.example": "A+", "www.nic.in": "A", "_unreachable": []})
    check("a host that left the list is not called newly reachable",
          swapped["newly_reachable"] == [], str(swapped["newly_reachable"]))
    check("a host that left the list is reported as dropped", swapped["dropped"] == ["nic.in"], str(swapped["dropped"]))
    check("a host that joined the list is reported as added", swapped["added"] == ["www.nic.in"], str(swapped["added"]))
    check("nothing changed means nothing reported",
          host_changes(previous, {"a.example": "A+", "b.example": "B", "_unreachable": ["x.example"]})["changed"] == [])
    check("the first run has nothing to compare with",
          host_changes(None, current)["compared_with"] is None)

    # a name with no DNS record is a defect in the list, not a host outage
    check("a name that does not resolve is counted apart from a host that refused",
          not_resolves({"error": "connection error: [Errno -2] Name or service not known"}), True)
    check("a host that timed out is not called unresolved",
          not not_resolves({"error": "connection error: timed out (tried 2 addresses)"}))
    check("a host that refused is not called unresolved",
          not not_resolves({"error": "connection error: [Errno 111] Connection refused"}))

    # a check that fired once and not again is intermittent; one that fired on
    # every recent run and stopped is a regression
    intermittent = [
        {"generated": "r1", "by_check": {"HSTS_INCONSISTENT": 1}},
        {"generated": "r2", "by_check": {}},
        {"generated": "r3", "by_check": {}},
        {"generated": "r4", "by_check": {}},
    ]
    check("a check that fired once and stopped is not a regression",
          history_report(intermittent, {})["regression"] == [],
          str(history_report(intermittent, {})["regression"]))
    steady = [
        {"generated": "r1", "by_check": {"NO_HSTS": 3}},
        {"generated": "r2", "by_check": {"NO_HSTS": 4}},
        {"generated": "r3", "by_check": {"NO_HSTS": 5}},
        {"generated": "r4", "by_check": {}},
    ]
    check("a check that fired on every recent run and stopped is a regression",
          history_report(steady, {})["regression"] == ["NO_HSTS"],
          str(history_report(steady, {})["regression"]))
    print(f"{total - failures}/{total} detector cases pass")
    return 0 if failures == 0 else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results", "measurement.json"))
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--workers", type=int, default=8, help="hosts audited at the same time")
    ap.add_argument("--selfcheck", action="store_true",
                    help="check the regression detector itself on synthetic history, no network")
    args = ap.parse_args()

    if args.selfcheck:
        return selfcheck()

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
        # the count as a number, so a figure that says "11 checks" has a key to
        # point at instead of a dict a citation reader cannot sum
        "rubric_checks": len(kavacham.RUBRIC),
        "hosts": {
            "listed": len(HOSTS),
            "reachable": len(reachable),
            # a name with no DNS record is a defect in the list, not a host having
            # a bad day: it can never answer, so it is counted apart from a host
            # that resolved and then refused or timed out
            "unresolved": sorted(r["host"] for r in first if not r.get("reachable") and not_resolves(r)),
            "unreachable": sorted(r["host"] for r in first
                                  if not r.get("reachable") and not not_resolves(r)),
        },
        "grades": grades,
        # the count of hosts carrying at least one finding: the page computes it in
        # the browser today, and a README row needs a file to point at
        "hosts_with_findings": len([r for r in reachable if r["findings"]]),
        # the total, not only the per-check counts: a README row states "18 findings"
        # and a reader should be able to point at one key that holds it
        "findings": sum(by_check.values()),
        # the one host a reader is most likely to check by hand, kept as its own
        # block so a figure can name spot_check.grade and spot_check.score rather
        # than an index into results[] that moves when the host list is reordered
        "spot_check": next(({"host": r["host"], "grade": r["grade"], "score": r["score"],
                             "findings": [f["check"] for f in r["findings"]],
                             "version": r.get("version")}
                            for r in reachable if r["host"] == "github.com"), None),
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
            "absent": next(((r.get("weak_probe") or {}).get("absent") for r in reachable if r.get("weak_probe")), []),
            "suites": next(((r.get("weak_probe") or {}).get("suites") for r in reachable if r.get("weak_probe")), []),
            "note": "the probe offers the weak suites this interpreter's OpenSSL has; families listed in absent are not built into it, so they are untested rather than clean",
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
    per_host = {r["host"]: r["grade"] for r in reachable}
    # the change detector compares whole sets, so a name that does not resolve
    # counts as not answering, the same as a host that refused: both mean the run
    # has no grade for it
    per_host["_unreachable"] = out["hosts"]["unreachable"] + out["hosts"]["unresolved"]
    runs = record_history({
        "generated": out["generated"],
        "listed": out["hosts"]["listed"],
        "reachable": out["hosts"]["reachable"],
        "grades": grades,
        "hosts_with_findings": len([r for r in reachable if r["findings"]]),
        "by_check": by_check,
        "hosts": {k: v for k, v in per_host.items() if k != "_unreachable"},
        "unreachable": out["hosts"]["unreachable"] + out["hosts"]["unresolved"],
        "unresolved": out["hosts"]["unresolved"],
    })
    out["history"] = history_report(runs, by_check, per_host)
    # A host that has never answered is not a one-run fact. Count the runs that
    # recorded which host was silent, so "23 of 24" is not read as a set whose
    # members are all alive and one is merely having a bad day.
    recorded = [r for r in runs if r.get("unreachable") is not None]
    silent = [h for h in HOSTS
              if recorded and all(h in (r.get("unreachable") or []) for r in recorded)]
    out["silent"] = {
        "hosts": silent,
        "runs": len(recorded),
        "note": "hosts in the fixed set that did not answer in any run that recorded which host was silent",
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)

    # the MISP export is built from this run, not from whatever measurement.json
    # held last time: two artifacts of one run must not be two different runs
    misp_summary = kavacham.write_misp(out["results"], os.path.join(HERE, "results", "misp-event.json"),
                                       args.out, out["generated"])
    with open(os.path.join(HERE, "results", "misp.json"), "w", encoding="utf-8") as fh:
        json.dump(misp_summary, fh, indent=2)
        fh.write("\n")
    print(f"misp: {misp_summary['attributes']} attributes, "
          f"{misp_summary['checks_passed']}/{misp_summary['checks_total']} read-back checks, "
          f"{len(misp_summary['hosts_with_findings'])} hosts")
    print(f"hosts: {len(HOSTS)} listed, {len(reachable)} reachable")
    if out["hosts"]["unresolved"]:
        print("UNRESOLVED: these names have no DNS record, which is a defect in the list rather than a host outage: "
              + ", ".join(out["hosts"]["unresolved"]))
    print(f"grades: {grades}")
    print(f"legacy TLS accepted: {len(legacy)} {legacy[:6]}")
    print(f"weak cipher accepted: {len(weak)} {weak}")
    print(f"no HSTS: {len(no_hsts)}")
    print(f"cert expiring soon: {len(expiring)} {expiring}")
    print(f"determinism: {len(grade_mismatches)} grade mismatches, "
          f"{len(mismatches) - len(grade_mismatches)} finding-only mismatches across {len(pairs)} hosts audited twice")
    changes = (out["history"].get("host_changes") or {})
    if changes.get("changed"):
        for c in changes["changed"]:
            print(f"host grade moved: {c['host']} {c['before']} -> {c['after']}" + (" (worse)" if c.get("worse") else ""))
    if changes.get("added") or changes.get("dropped"):
        print("the host list changed: added " + (", ".join(changes["added"]) or "nothing")
              + "; dropped " + (", ".join(changes["dropped"]) or "nothing")
              + " (a dropped host is not a recovered one)")
    if changes.get("newly_unreachable"):
        print("REGRESSION: hosts that answered in the previous run and did not here: "
              + ", ".join(changes["newly_unreachable"]))
    if out["history"].get("regression"):
        print("REGRESSION: these checks fired on every one of the last runs and fired on nothing here: "
              + ", ".join(out["history"]["regression"]))
    if out["history"]["stopped_firing"]:
        print("not seen in this run (fired in an earlier one, may be an intermittent host): "
              + ", ".join(out["history"]["stopped_firing"]))
    if silent:
        print(f"silent in all {len(recorded)} run(s) that recorded which host it was: " + ", ".join(silent))
    print(f"history: {out['history']['runs']} run(s) recorded in results/history.json")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
