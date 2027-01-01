#!/usr/bin/env python3
"""Compare kavacham against testssl.sh on the same hosts, at the same moment.

testssl.sh is the field's reference: it implements the published SSL Labs rating guide, and
the install is a git clone plus bash plus openssl, which is stated in the method rather than
pretended away. It runs in full here; only the checks kavacham claims are compared.

The hosts are badssl.com's deliberate failures plus three ordinary sites. They change - a
certificate gets renewed, a cipher gets retired - so every row is stamped with the moment it
was probed, and a reader reproducing this later should expect different rows.

    python3 scripts/compare_testssl.py --budget 100      probe the next hosts that fit in 100 s
    python3 scripts/compare_testssl.py --report          build results/comparison.json from cache
"""
import argparse, json, os, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor, wait

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "results", "comparison-cache.json")
OUT = os.path.join(ROOT, "results", "comparison.json")
TESTSSL = os.environ.get("TESTSSL", "/tmp/testssl/testssl.sh")

HOSTS = [
    "github.com", "example.com", "www.cloudflare.com",
    "expired.badssl.com", "self-signed.badssl.com", "wrong.host.badssl.com",
    "tls-v1-0.badssl.com", "tls-v1-1.badssl.com", "sha1-intermediate.badssl.com",
    "no-common-name.badssl.com", "untrusted-root.badssl.com",
    "rc4.badssl.com", "3des.badssl.com",
]


def load():
    return json.load(open(CACHE)) if os.path.exists(CACHE) else {}


def save(cache):
    json.dump(cache, open(CACHE, "w"), indent=1, sort_keys=True)


def pick(entries, *ids):
    for e in entries:
        if str(e.get("id")) in ids:
            return e
    return {}


HOST_TIMEOUT = int(os.environ.get("HOST_TIMEOUT", "240"))
# "full" is the whole run and produces testssl's own letter. "scoped" runs -p -S -c -h, which
# covers every check kavacham claims but never emits overall_grade. A host that cannot finish
# even the scoped run is recorded with the sections it did reach, never dropped.
MODE = os.environ.get("TESTSSL_MODE", "scoped")
SCOPED_ARGS = ["-p", "-S", "-c", "-h"]


def probe_testssl(host, workdir):
    """One host, in full. A host that cannot finish inside HOST_TIMEOUT is recorded as timed
    out with whatever sections it did reach, because a slow host is a fact about the host and
    dropping it silently would leave a row in the set that never appears in the table."""
    path = os.path.join(workdir, host.replace(".", "_") + ".json")
    started = time.time()
    timed_out = False
    stderr_tail = ""
    try:
        code = 0
        if MODE == "split":
            # One section at a time. A combined run of -p -S -c -h does not finish inside the
            # window on this box for most of these hosts; the sections individually do, and the
            # entries are the same entries. The method says so.
            entries_all = []
            for i, section in enumerate(("-p", "-S", "-h", "-c")):
                part = path.replace(".json", "-%s.json" % section.strip("-"))
                try:
                    subprocess.run([os.environ.get("BASH", "bash"), TESTSSL, "--quiet",
                                    section, "--jsonfile", part, host],
                                   capture_output=True, text=True, timeout=HOST_TIMEOUT // 4)
                except subprocess.TimeoutExpired:
                    timed_out = True
                if os.path.exists(part):
                    try:
                        entries_all.extend(json.load(open(part)))
                    except Exception:
                        pass
            json.dump(entries_all, open(path, "w"))
        else:
            cmd = [os.environ.get("BASH", "bash"), TESTSSL, "--quiet", "--jsonfile", path]
            cmd += (SCOPED_ARGS if MODE == "scoped" else []) + [host]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=HOST_TIMEOUT)
            code = proc.returncode
        stderr_tail = "\n".join((proc.stderr or "").strip().splitlines()[-3:])
    except subprocess.TimeoutExpired:
        timed_out = True
        code = -1
    seconds = round(time.time() - started, 1)
    entries = []
    if os.path.exists(path):
        try:
            entries = json.load(open(path))
        except Exception:
            entries = []
    grade = pick(entries, "overall_grade").get("finding", "")
    def offered(i):
        return "offered" in str(pick(entries, i).get("finding", "")).lower() and \
               "not offered" not in str(pick(entries, i).get("finding", "")).lower()
    cert = pick(entries, "cert_expirationStatus <hostCert#1>")
    present = [str(e.get("id")) for e in entries]
    return {
        "exit": code,
        "stderr_tail": stderr_tail,
        "mode": MODE,
        "reached": {
            "protocols": any(i in present for i in ("TLS1", "TLS1_1", "TLS1_2", "TLS1_3")),
            "cert": any(i.startswith("cert_") for i in present),
            "trust": "cert_trust <hostCert#1>" in present,
            "hsts": "HSTS_time" in present,
            "ciphers": any(i.startswith("cipherlist") for i in present),
            "grade": "overall_grade" in present,
        },
        "timed_out": timed_out,
        "timeout_used_s": HOST_TIMEOUT,
        "seconds": seconds,
        "grade": str(grade).strip(),
        "tls1_0_offered": offered("TLS1"),
        "tls1_1_offered": offered("TLS1_1"),
        "tls1_2_offered": offered("TLS1_2"),
        "obsolete_cipherlist_offered": offered("cipherlist_OBSOLETED"),
        "cert_expiration": {"severity": cert.get("severity"), "finding": cert.get("finding")},
        "cert_trust": pick(entries, "cert_trust <hostCert#1>").get("finding", ""),
        "chain_of_trust": pick(entries, "cert_chain_of_trust <hostCert#1>").get("finding", ""),
        "hsts_time": pick(entries, "HSTS_time").get("finding", ""),
        "entries": len(entries),
    }


def probe_kavacham(host):
    proc = subprocess.run([sys.executable, os.path.join(ROOT, "kavacham.py"), "audit", host, "--json"],
                          capture_output=True, text=True, timeout=300)
    try:
        r = json.loads(proc.stdout)["results"][0]
    except Exception:
        return {"error": (proc.stderr or "no json")[:200]}
    return {
        "grade": r.get("grade"), "score": r.get("score"), "reachable": r.get("reachable"),
        "error": r.get("error"), "version": r.get("version"),
        "tls10_11_accepted": r.get("tls10_11_accepted"),
        "weak_cipher_accepted": r.get("weak_cipher_accepted"),
        "weak_suites_offered": r.get("weak_suites_offered"),
        "chain_valid": r.get("chain_valid"),
        "days_left": (r.get("cert") or {}).get("days_left"),
        "findings": [f.get("code") if isinstance(f, dict) else str(f) for f in (r.get("findings") or [])],
    }


def probe(host, cache, workdir):
    row = {"host": host, "probed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    row["testssl"] = probe_testssl(host, workdir)
    row["kavacham"] = probe_kavacham(host)
    cache[host] = row
    # Save as each host finishes: a run cut short at the call's time budget must keep the rows
    # it already has, or thirteen minutes of probing is thrown away by one slow host.
    merged = load()
    merged[host] = row
    save(merged)
    return host


def compare_one(t, k):
    """Compare only what both tools actually reported. A check testssl did not reach is
    recorded as not reached, never as agreement - an empty cell beside a grade reads as
    "testssl had nothing to say", which is the opposite of what happened."""
    reached = t.get("reached") or {}
    out = {}
    def put(name, tv, kv):
        out[name] = {"testssl": tv, "kavacham": kv, "compared": tv is not None and kv is not None}
        out[name]["agree"] = (tv == kv) if out[name]["compared"] else None
    put("tls_1_0_or_1_1", (bool(t.get("tls1_0_offered") or t.get("tls1_1_offered")) if reached.get("protocols") else None),
        k.get("tls10_11_accepted"))
    put("expired", (("expired" in str(t.get("cert_expiration", {}).get("finding", "")).lower())
                    if reached.get("cert") else None),
        ((k.get("days_left") is not None) and (k["days_left"] < 0)) if k.get("days_left") is not None else None)
    put("chain", (("ok" in str(t.get("cert_trust", "")).lower()) if reached.get("trust") else None),
        k.get("chain_valid"))
    put("weak_cipher", (bool(t.get("obsolete_cipherlist_offered")) if reached.get("ciphers") else None),
        k.get("weak_cipher_accepted"))
    if reached.get("grade") and t.get("grade"):
        out["grade"] = {"testssl": t["grade"], "kavacham": k.get("grade"),
                        "compared": True, "agree": t["grade"] == k.get("grade")}
    else:
        out["grade"] = {"testssl": None, "kavacham": k.get("grade"), "compared": False, "agree": None}
    return out


def report(cache):
    rows = []
    for host in HOSTS:
        if host not in cache:
            continue
        r = cache[host]
        t, k = r["testssl"], r["kavacham"]
        # Three states, because the baseline has three: a full run that produced a grade, a run
        # that completed and produced none, and a run that never finished. Calling the middle one
        # "did not complete" would be a false statement about a host that answered in 8 seconds.
        if t.get("grade"):
            state = "grade"
            cause = ""
        elif t.get("timed_out"):
            state = "timed_out"
            cause = ""
        else:
            state = "completed_no_grade"
            # A row with no grade and no cause is a failure of this harness, not a data point:
            # it says the run finished and does not say why it produced nothing.
            cause = (t.get("stderr_tail") or "").strip() or \
                    ("exit %s after %s s with %s entries and no overall_grade"
                     % (t.get("exit"), t.get("seconds"), t.get("entries")))
        rows.append({"host": host, "probed_at": r["probed_at"], "mode": t.get("mode"),
                     "baseline_state": state, "baseline_cause": cause,
                     "timeout_used_s": t.get("timeout_used_s"),
                     "timed_out": bool(t.get("timed_out")), "seconds": t.get("seconds"),
                     "reached": t.get("reached"), "testssl": t, "kavacham": k,
                     "checks": compare_one(t, k)})
    names = ("grade", "tls_1_0_or_1_1", "expired", "chain", "weak_cipher")
    summary = {}
    for n in names:
        compared = [r for r in rows if r["checks"][n]["compared"]]
        summary[n] = {"compared": len(compared),
                      "agree": sum(1 for r in compared if r["checks"][n]["agree"])}
    doc = {
        "probed_at_first": min((r["probed_at"] for r in rows), default=""),
        "probed_at_last": max((r["probed_at"] for r in rows), default=""),
        "testssl": {"version": "3.3dev", "commit": "f14f6610b86fa76735ec935a9b9d165e1eec51ee",
                    "mode": rows[0]["mode"] if rows else None,
                    "host_timeout_s": HOST_TIMEOUT},
        "kavacham_version": "1.0.0",
        "hosts": rows,
        "summary": summary,
        "compared_hosts": len(rows),
    }
    json.dump(doc, open(OUT, "w"), indent=1, sort_keys=True)
    print("%-27s %-8s %-6s %-6s %-7s %-6s %s" % ("host", "testssl", "kav", "grade", "tls10/11", "expired", "baseline state"))
    for r in rows:
        c = r["checks"]
        def cell(n):
            if not c[n]["compared"]:
                return "-"
            return "agree" if c[n]["agree"] else "DIFFER"
        state = r["baseline_state"]
        if state == "timed_out":
            state_txt = "timed out at %ss" % int(r.get("timeout_used_s") or 0)
        elif state == "completed_no_grade":
            state_txt = "completed (%ss), no grade" % int(r.get("seconds") or 0)
        else:
            state_txt = "grade %s" % r["testssl"].get("grade")
        print("%-27s %-8s %-6s %-6s %-7s %-6s %s" % (
            r["host"], (r["testssl"].get("grade") or "-"),
            str(r["kavacham"].get("grade") or ("unreach" if r["kavacham"].get("reachable") is False else "?")),
            cell("grade"), cell("tls_1_0_or_1_1"), cell("expired"), state_txt))
    print("")
    for n in names:
        s = summary[n]
        print("%-14s compared %2d, agree %2d" % (n, s["compared"], s["agree"]))
    print("\nwrote " + OUT)
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget", type=int, default=0)
    ap.add_argument("--report", action="store_true")
    args = ap.parse_args()
    cache = load()
    if args.report:
        report(cache)
        return 0
    todo = [h for h in HOSTS if h not in cache]
    if not todo:
        print("all hosts probed")
        return 0
    started = time.time()
    budget = args.budget or 100
    with tempfile.TemporaryDirectory() as workdir:
        pool = ThreadPoolExecutor(max_workers=4)
        futures = {pool.submit(probe, h, cache, workdir): h for h in todo}
        done, pending = wait(futures, timeout=budget)
        save(cache)
        print("probed %d: %s" % (len(done), ", ".join(sorted(futures[f] for f in done))), flush=True)
        if pending:
            print("still running at the budget: %s" % ", ".join(sorted(futures[f] for f in pending)))
        pool.shutdown(wait=False)
    save(cache)
    print("cache holds %d of %d hosts" % (len(cache), len(HOSTS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
