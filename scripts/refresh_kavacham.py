#!/usr/bin/env python3
"""Re-measure the kavacham column for every cached host, with the engine as it is now.

The comparison's kavacham half must come from one build of the tool. Rows cached before a
fix would otherwise sit in the same table as rows measured after it, and the reader cannot
tell which grade came from which code.
"""
import json, os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "results", "comparison-cache.json")


def measure(host):
    p = subprocess.run([sys.executable, os.path.join(ROOT, "kavacham.py"), "audit", host, "--json"],
                       capture_output=True, text=True, timeout=300)
    try:
        r = json.loads(p.stdout)["results"][0]
    except Exception:
        return host, {"error": (p.stderr or "no json")[:200]}
    return host, {
        "grade": r.get("grade"), "score": r.get("score"), "reachable": r.get("reachable"),
        "error": r.get("error"), "version": r.get("version"),
        "tls10_11_accepted": r.get("tls10_11_accepted"), "tls10_11_state": r.get("tls10_11_state"),
        "weak_cipher_accepted": r.get("weak_cipher_accepted"), "weak_suites_offered": r.get("weak_suites_offered"),
        "chain_valid": r.get("chain_valid"), "days_left": (r.get("cert") or {}).get("days_left"),
        "graded": r.get("graded"), "not_graded": r.get("not_graded"), "not_graded_kind": r.get("not_graded_kind"),
        "findings": [f.get("check") if isinstance(f, dict) else str(f) for f in (r.get("findings") or [])],
        "measured_at": r.get("checked_at"),
    }


def main():
    cache = json.load(open(CACHE))
    hosts = sorted(cache)
    with ThreadPoolExecutor(max_workers=1) as pool:
        for host, k in pool.map(measure, hosts):
            cache[host]["kavacham"] = k
            print("%-28s %s %s" % (host, k.get("grade"), k.get("not_graded_kind") or ""))
    json.dump(cache, open(CACHE, "w"), indent=1, sort_keys=True)
    print("refreshed %d hosts" % len(hosts))


if __name__ == "__main__":
    main()
