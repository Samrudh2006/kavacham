#!/usr/bin/env python3
"""hsts_reads.py - read one host's HSTS header several times and show the spread.

kavacham reads the header twice per audit and reports HSTS_INCONSISTENT when the
two reads disagree. This script is the evidence for why: it reads the same host
several times in a row and prints every value it got. paypal.com answered one
connection with max-age=300 and another with no header at all on 2026-12-27,
which is a defect in a single-read scanner, not in the host.

    python3 hsts_reads.py [--out results/hsts-reads.json]
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import time
import warnings
import http.client

warnings.filterwarnings("ignore")

TARGETS = [("paypal.com", 6), ("github.com", 3), ("cloudflare.com", 3)]


def read_once(host, timeout=8):
    ctx = ssl.create_default_context()
    try:
        conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
        conn.request("GET", "/", headers={"User-Agent": "kavacham-hsts-reads/1.0"})
        resp = conn.getresponse()
        value = resp.getheader("strict-transport-security") or ""
        resp.read(0)
        conn.close()
        return {"value": value, "status": resp.status}
    except Exception as exc:  # noqa: BLE001 - a read that failed is data too
        return {"value": "", "error": f"{type(exc).__name__}: {str(exc)[:100]}"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "hsts-reads.json"))
    args = ap.parse_args()

    hosts = []
    for host, count in TARGETS:
        reads = [read_once(host) for _ in range(count)]
        values = sorted({r["value"] for r in reads})
        hosts.append({
            "host": host,
            "reads": reads,
            "distinct_values": values,
            "consistent": len(values) == 1,
            "count": count,
        })

    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "note": "Each read is a fresh HTTPS connection, header only. A single-read scanner reports the value it happened to hit; kavacham reads twice and reports HSTS_INCONSISTENT when they differ.",
        "hosts": hosts,
        "summary": {
            "hosts_read": len(hosts),
            "reads": sum(h["count"] for h in hosts),
            "inconsistent": [h["host"] for h in hosts if not h["consistent"]],
        },
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
        fh.write("\n")

    for h in hosts:
        print(f"{h['host']:16} {h['count']} reads -> {h['distinct_values']}  {'consistent' if h['consistent'] else 'INCONSISTENT'}")
    print(f"{len(out['summary']['inconsistent'])} of {len(hosts)} hosts answered differently across reads")


if __name__ == "__main__":
    main()
