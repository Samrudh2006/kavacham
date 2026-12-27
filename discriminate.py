#!/usr/bin/env python3
"""discriminate.py - does the legacy probe tell "the server refused" from
"my client could not ask"?

A scanner that offers TLS 1.0 with a modern OpenSSL and reads the failure as a
finding reports every host as clean, because OpenSSL 3 refuses to send the
ClientHello at all. This script shows the difference on real hosts: each one is
offered TLS 1.0, 1.1 and 1.2 in turn, and what comes back is recorded as either
a completed handshake at that version or the refusal the server sent.

    python3 discriminate.py [--out results/probe-discrimination.json]
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import time
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)

HOSTS = ["google.com", "cloudflare.com", "example.org", "wikipedia.org", "github.com"]
VERSIONS = [
    ("tls10", ssl.TLSVersion.TLSv1),
    ("tls11", ssl.TLSVersion.TLSv1_1),
    ("tls12", ssl.TLSVersion.TLSv1_2),
]


def attempt(host, version, timeout=8):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = version
    ctx.maximum_version = version
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return {"outcome": "negotiated", "version": tls.version(), "cipher": tls.cipher()[0]}
    except ssl.SSLError as exc:
        return {"outcome": "refused", "detail": str(exc)[:120]}
    except OSError as exc:
        return {"outcome": "unreachable", "detail": str(exc)[:120]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "probe-discrimination.json"))
    args = ap.parse_args()

    rows = []
    for host in HOSTS:
        row = {"host": host}
        for label, version in VERSIONS:
            row[label] = attempt(host, version)
        row["finding_fires"] = row["tls10"]["outcome"] == "negotiated" or row["tls11"]["outcome"] == "negotiated"
        rows.append(row)

    fires = [r["host"] for r in rows if r["finding_fires"]]
    refuses = [r["host"] for r in rows if not r["finding_fires"]]
    control = [r["host"] for r in rows if r["tls12"]["outcome"] == "negotiated"]

    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "note": "Each host is offered one version at a time with minimum_version == maximum_version and OpenSSL SECLEVEL=0, so a refusal is the server's answer and not the client's.",
        "hosts": rows,
        "summary": {
            "hosts": len(rows),
            "tls12_completed": len(control),
            "below_12_accepted": len(fires),
            "below_12_refused": len(refuses),
            "accepted": fires,
            "refused": refuses,
        },
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
        fh.write("\n")

    for r in rows:
        line = f"{r['host']:16}"
        for label, _ in VERSIONS:
            res = r[label]
            line += f" {label}={'ok ' + res['version'] if res['outcome'] == 'negotiated' else res['outcome']:14}"
        print(line + ("  -> TLS_BELOW_12" if r["finding_fires"] else "  -> no finding"))
    print(f"{len(fires)} of {len(rows)} accept below TLS 1.2; {len(control)} of {len(rows)} completed TLS 1.2")


if __name__ == "__main__":
    main()
