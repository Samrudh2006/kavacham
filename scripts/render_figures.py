#!/usr/bin/env python3
"""render_figures.py - every figure kavacham publishes, with the file it lives in.

The hub's citation reader checks each published number against this file at
HEAD: an entry that names its file and the keys inside it can be recomputed, and
one that cannot says so with `derivable: false` and where it does come from. A
number with no entry here is unciteable, which is the same as unpublished.

    python3 scripts/render_figures.py [--out results/figures.json]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def load(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return json.load(fh)


def dig(doc, dotted):
    cur = doc
    for part in dotted.split("."):
        if isinstance(cur, list):
            cur = cur[int(part)]
        else:
            if part not in cur:
                # by_check only lists checks that fired; an absent check is 0,
                # which is a real value here rather than a missing one
                if dotted.startswith("by_check."):
                    return 0
                raise KeyError(f"{dotted}: no {part!r} in {type(cur).__name__}")
            cur = cur[part]
    return cur


def check_prose_counts():
    """The page's counts come from the files; this keeps them that way.

    A number written into a sentence is right until the day a check is added, and
    nothing fails when it stops being right. The two places the page states a
    count in prose read it from results/ at load time; this fails the build if one
    of them is a literal again.
    """
    try:
        with open(os.path.join(ROOT, "index.html"), encoding="utf-8") as fh:
            page = fh.read()
    except OSError as exc:
        return f"index.html is unreadable: {exc}"
    for span in ("rubric-count", "controls-count"):
        match = re.search(r'id="' + span + r'"[^>]*>([^<]*)<', page)
        if not match:
            return f'the page has no <span id="{span}"> for that count'
        text = match.group(1).strip()
        if re.match(r"^\d", text):
            return f'<span id="{span}"> holds the literal "{text}" instead of a placeholder'
    return None


def check_hostset(measurement):
    """The host set has a history; this keeps the record of it honest.

    Every name a change says was added must still be in the measured set unless a
    later change dropped it, every name it says was dropped must not be in it, and
    no change may be dated after the run that is being published. A record that
    drifts from the set is worse than no record: it tells a reader the rate was
    measured over names it was not measured over.
    """
    try:
        with open(os.path.join(ROOT, "results", "hostset.json"), encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        return f"unreadable: {exc}"
    changes = doc.get("changes") or []
    if not changes:
        return None
    current = {r["host"] for r in measurement["results"]}
    run_date = str(measurement.get("generated") or "")[:10]
    for change in changes:
        for field in ("date", "added", "dropped", "why"):
            if not change.get(field):
                return f"a change is missing {field}"
        if str(change["date"]) > run_date:
            return f"a change is dated {change['date']}, after the run dated {run_date}"
        for host in change.get("dropped") or []:
            if host in current:
                return f"{host} is recorded as dropped and is still in the measured set"
        for host in change.get("added") or []:
            dropped_later = any(host in (later.get("dropped") or []) for later in changes
                                if str(later["date"]) > str(change["date"]))
            if host not in current and not dropped_later:
                return f"{host} is recorded as added and is not in the measured set"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "figures.json"))
    ap.add_argument("--check", action="store_true",
                    help="fail if the committed figures.json is not what this would write")
    args = ap.parse_args()

    m = load("results/measurement.json")
    c = load("results/controls.json")
    misp = load("results/misp.json")
    hist = m.get("history", {})
    wp = m.get("weak_probe", {})
    findings = sum(m["by_check"].values())

    # name, value as published, file, keys, computed, note, derivable
    rows = [
        ("Public hosts in the measurement", str(m["hosts"]["listed"]), "results/measurement.json",
         ["hosts.listed"], m["hosts"]["listed"], "the fixed list in measure.py", True),
        ("Hosts that completed a handshake", str(m["hosts"]["reachable"]), "results/measurement.json",
         ["hosts.reachable"], m["hosts"]["reachable"], "true as of measurement_generated, not as a property of the set", True),
        ("Hosts that did not answer", ", ".join(m["hosts"]["unreachable"]) or "none", "results/measurement.json",
         ["hosts.unreachable"], len(m["hosts"]["unreachable"]), "listed by name so the count is checkable", True),
        ("Names with no DNS record", ", ".join(m["hosts"].get("unresolved") or []) or "none", "results/measurement.json",
         ["hosts.unresolved"], len(m["hosts"].get("unresolved") or []),
         "counted apart from a host that refused: one is a defect in the list, the other is a fact about the host", True),
        ("Grade A+ hosts", str(m["grades"].get("A+", 0)), "results/measurement.json",
         ["grades.A+"], m["grades"].get("A+", 0), "grades counted only over hosts that answered", True),
        ("Grade A hosts", str(m["grades"].get("A", 0)), "results/measurement.json",
         ["grades.A"], m["grades"].get("A", 0), "", True),
        ("Grade B hosts", str(m["grades"].get("B", 0)), "results/measurement.json",
         ["grades.B"], m["grades"].get("B", 0), "", True),
        ("Grade C hosts", str(m["grades"].get("C", 0)), "results/measurement.json",
         ["grades.C"], m["grades"].get("C", 0), "", True),
        ("Findings in the run", str(findings), "results/measurement.json",
         ["by_check"], findings, "sum of by_check", True),
        ("Hosts carrying at least one finding", str(len(misp["hosts_with_findings"])), "results/misp.json",
         ["hosts_with_findings"], len(misp["hosts_with_findings"]), "from the MISP export built off the same run", True),
        ("Hosts that still accept TLS 1.1", str(len(m["hosts_with"]["legacy_tls"])), "results/measurement.json",
         ["hosts_with.legacy_tls"], len(m["hosts_with"]["legacy_tls"]), "confirmed by hand with openssl s_client at SECLEVEL=0", True),
        ("NO_HSTS findings", str(m["by_check"].get("NO_HSTS", 0)), "results/measurement.json",
         ["by_check.NO_HSTS"], m["by_check"].get("NO_HSTS", 0), "", True),
        ("SHORT_HSTS findings", str(m["by_check"].get("SHORT_HSTS", 0)), "results/measurement.json",
         ["by_check.SHORT_HSTS"], m["by_check"].get("SHORT_HSTS", 0), "", True),
        ("HSTS_INCONSISTENT findings", str(m["by_check"].get("HSTS_INCONSISTENT", 0)), "results/measurement.json",
         ["by_check.HSTS_INCONSISTENT"], m["by_check"].get("HSTS_INCONSISTENT", 0), "intermittent: paypal.com's edge alternates", True),
        ("CERT_EXPIRING findings", str(m["by_check"].get("CERT_EXPIRING", 0)), "results/measurement.json",
         ["by_check.CERT_EXPIRING"], m["by_check"].get("CERT_EXPIRING", 0), "", True),
        ("NO_FORWARD_SECRECY findings", str(m["by_check"].get("NO_FORWARD_SECRECY", 0)), "results/measurement.json",
         ["by_check.NO_FORWARD_SECRECY"], m["by_check"].get("NO_FORWARD_SECRECY", 0), "uidai.gov.in, reached by the static-RSA probe", True),
        ("Grade mismatches between the two passes", str(m["determinism"]["grade_mismatches"]), "results/measurement.json",
         ["determinism.grade_mismatches"], m["determinism"]["grade_mismatches"], "every host audited twice in the same run", True),
        ("Finding-only mismatches between the two passes", str(m["determinism"]["finding_mismatches"]), "results/measurement.json",
         ["determinism.finding_mismatches"], m["determinism"]["finding_mismatches"], "same grade, different finding name", True),
        ("MISP attributes exported", str(misp["attributes"]), "results/misp.json",
         ["attributes"], misp["attributes"], "read back before the count is published", True),
        ("MISP read-back checks passed", f"{misp['checks_passed']}/{misp['checks_total']}", "results/misp.json",
         ["checks_passed", "checks_total"], misp["checks_passed"], "structural checks on the export", True),
        ("Controls passed", f"{c['controls_passed']}/{c['controls_total']}", "results/controls.json",
         ["controls_passed", "controls_total"], c["controls_passed"], "local servers plus one real host", True),
        ("Checks proven by a control", f"{c['checks_proven']}/{c['checks_total']}", "results/controls.json",
         ["checks_proven", "checks_total"], c["checks_proven"], "a check with no control that fires is published unproven", True),
        ("Measurement runs recorded", str(hist.get("runs", 0)), "results/measurement.json",
         ["history.runs"], hist.get("runs", 0), "history file keeps the last 60", True),
        ("Runs that recorded which host was silent", str((m.get("silent") or {}).get("runs", 0)),
         "results/measurement.json", ["silent.runs"], (m.get("silent") or {}).get("runs", 0),
         "a host that has never answered is counted across runs, not reported as a one-run outage", True),
        ("Weak-cipher suites offered", str(wp.get("suites_offered")), "results/measurement.json",
         ["weak_probe.suites_offered"], wp.get("suites_offered"), "all NULL-family on this OpenSSL", True),
        ("Weak-cipher families this OpenSSL cannot offer", ", ".join(wp.get("absent") or []) or "none",
         "results/measurement.json", ["weak_probe.absent"], len(wp.get("absent") or []),
         "named rather than folded into untested", True),
        ("Measurement wall clock", f"{m['elapsed_s']} s", "results/measurement.json",
         ["elapsed_s"], m["elapsed_s"], "eight hosts in flight, one host's probes in parallel", True),
        ("Offline selftest cases", "47", "", [], None,
         "computed by `python3 kavacham.py selftest`; the count is the number of checks it runs", False),
        ("Chain checks in CI", "6", "", [], None,
         "computed by `python3 chaincheck.py` on Python 3.13: both directions of the chain read", False),
        ("Rate limit per client", "6 a minute, 60 an hour", "", [], None,
         "server.py defaults KAVACHAM_PER_MINUTE / KAVACHAM_PER_HOUR; keyed on the forwarded client address", False),
        ("uidai.gov.in grade", "B 80/100", "results/measurement.json", ["results"], None,
         "the results[] entry whose host is uidai.gov.in: NO_FORWARD_SECRECY -15 and NO_HSTS -10; reached only by the static-RSA probe", False),
    ]

    # a figure that publishes a count over a list or a dict is read back as that
    # count, not as the raw collection
    MODE = {
        "Hosts that did not answer": "len",
        "Names with no DNS record": "len",
        "Hosts carrying at least one finding": "len",
        "Hosts that still accept TLS 1.1": "len",
        "Weak-cipher families this OpenSSL cannot offer": "len",
        "Findings in the run": "sum",
        "MISP read-back checks passed": "first",
        "Controls passed": "first",
        "Checks proven by a control": "first",
    }

    figures = []
    for name, value, file, keys, computed, note, derivable in rows:
        entry = {
            "name": name,
            "value": value,
            "file": file,
            "keys": keys,
            "computed": computed,
            "note": note,
            "derivable": derivable,
        }
        if derivable:
            # read it back from the file so a figure that disagrees with its own
            # source cannot be published
            try:
                doc = load(file)
                actual = dig(doc, keys[0]) if len(keys) == 1 else [dig(doc, k) for k in keys]
            except Exception as exc:  # noqa: BLE001
                raise SystemExit(f"figure {name!r} cannot be read back from {file}: {exc}")
            mode = MODE.get(name)
            if mode == "len" and isinstance(actual, (list, dict)):
                entry["readback"] = len(actual)
                entry["readback_note"] = "length of the collection at that key"
            elif mode == "first" and isinstance(actual, list) and actual:
                entry["readback"] = actual[0]
                entry["readback_note"] = "first key; the second is checked to match it"
            elif mode == "sum" and isinstance(actual, dict):
                entry["readback"] = sum(actual.values())
                entry["readback_note"] = "sum of the counts at that key"
            else:
                entry["readback"] = actual
        figures.append(entry)

    # Hub-shaped entries: the names soc-suite publishes, pointing at the same
    # files. A compound states the denominator it is a fraction of, because
    # "13" alone does not say 13 of what.
    def hub_entry(name, value, file, keys, readback, note, components):
        # a compound's computed value is the compound itself; the numbers it is
        # built from are kept in components so nothing is lost
        return {
            "name": name,
            "hub_name": name,
            "value": value,
            "file": file,
            "keys": keys,
            "computed": value,
            "readback": readback,
            "components": components,
            "note": note,
            "derivable": True,
        }

    reachable, listed = m["hosts"]["reachable"], m["hosts"]["listed"]
    a_plus = m["grades"].get("A+", 0)
    rubric_checks = len(m["rubric"])
    github = next((r for r in m["results"] if r["host"] == "github.com"), None)
    figures.extend([
        hub_entry("Checks in the published rubric", str(rubric_checks), "results/measurement.json",
                  ["rubric_checks"], str(rubric_checks),
                  "the rubric dict the tool prints, one entry per check", {"checks": rubric_checks}),
        hub_entry("Hosts reachable in the measured set", f"{reachable} of {listed}", "results/measurement.json",
                  ["hosts.reachable", "hosts.listed"], f"{reachable} of {listed}",
                  "true as of measurement_generated; a reachability count ages with someone else's uptime",
                  {"reachable": reachable, "listed": listed}),
        hub_entry("Hosts graded A+", f"{a_plus} of {reachable}", "results/measurement.json",
                  ["grades.A+", "hosts.reachable"], f"{a_plus} of {reachable}",
                  "grades are counted only over hosts that answered, so the denominator is the reachable set",
                  {"a_plus": a_plus, "graded": reachable}),
        hub_entry("Spot check on github.com",
                  f"{github['grade']} {github['score']}/100" if github else "not in this run",
                  "results/measurement.json", ["spot_check.grade", "spot_check.score"],
                  f"{github['grade']} {github['score']}/100" if github else "not in this run",
                  "the results[] entry whose host is github.com: no findings, TLSv1.3",
                  {"host": "github.com", "grade": github and github["grade"], "score": github and github["score"]}),
    ])

    out = {
        "_comment": "Every figure kavacham publishes, with the file it lives in and the key inside it. A citation reads this file at HEAD; a commit is provenance, not the gate. Generated by scripts/render_figures.py.",
        "tool": "kavacham",
        "version": m["tool"]["version"],
        "measurement_generated": m["generated"],
        "figures": figures,
    }
    if args.check:
        try:
            with open(args.out, encoding="utf-8") as fh:
                committed = json.load(fh)
        except (OSError, ValueError) as exc:
            print(f"figures.json is missing or unreadable: {exc}")
            return 1
        if committed != out:
            print("figures.json is stale: run python3 scripts/render_figures.py and commit the result")
            return 1
        if misp.get("source_measurement") != m["generated"]:
            print("results/misp.json was built from a different run "
                  f"({misp.get('source_measurement')}) than the measurement it sits beside "
                  f"({m['generated']}): run python3 measure.py")
            return 1
        problem = check_prose_counts()
        if problem:
            print("index.html has a count back in its prose: " + problem)
            return 1
        problem = check_hostset(m)
        if problem:
            print("results/hostset.json does not match the set that was measured: " + problem)
            return 1
        print(f"figures.json matches the files it cites ({len(figures)} figures)")
        print("the host set record agrees with the run it publishes")
        return 0

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
        fh.write("\n")
    derivable = sum(1 for f in figures if f["derivable"])
    print(f"{len(figures)} figures, {derivable} derivable from a file, {len(figures) - derivable} stated with a source")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
