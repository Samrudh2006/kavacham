#!/usr/bin/env python3
"""kavacham - a TLS configuration auditor with a published grading rubric.

It connects to a host, records what the server actually negotiated, and grades
the configuration against a rubric that is written down here, in the code, so a
grade can be argued with instead of taken on trust. Every finding carries the
points it cost and the points that would come back if it were fixed.

    python3 kavacham.py audit example.org
    python3 kavacham.py audit --hosts-file hosts.txt --json --out report.json
    python3 kavacham.py audit example.org --fail-on B

Exit codes: 0 grade at or above --fail-on, 1 below it, 2 usage error.
Standard library only; Windows, Linux and Termux.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import socket
import ssl
import sys
import time
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# The rubric. Every deduction is here, with the reason, so the grade is a
# published rule and not an opinion.
# ---------------------------------------------------------------------------

RUBRIC = {
    "TLS_BELOW_12": {"points": 30, "title": "TLS 1.0 or 1.1 accepted", "why": "Both are deprecated and both still allow old attack paths."},
    "WEAK_CIPHER": {"points": 25, "title": "A weak cipher suite was accepted", "why": "RC4, 3DES, DES, NULL or EXPORT ciphers are broken or trivially downgraded."},
    "NO_FORWARD_SECRECY": {"points": 15, "title": "No forward secrecy on the negotiated suite", "why": "A stolen private key decrypts recorded traffic if the suite is not ephemeral."},
    "CERT_EXPIRED": {"points": 40, "title": "Certificate is expired or not yet valid", "why": "Clients will refuse the connection."},
    "CERT_EXPIRING": {"points": 10, "title": "Certificate expires within 14 days", "why": "Renewal is late enough to be a risk this week."},
    "CHAIN_INVALID": {"points": 50, "title": "Chain does not validate against the trust store", "why": "A client with a normal trust store cannot verify the server."},
    "WEAK_KEY": {"points": 20, "title": "Certificate key is under 2048 bits or not EC", "why": "Small RSA keys are within reach of current factoring effort."},
    "SHA1_SIGNATURE": {"points": 20, "title": "Certificate is signed with SHA-1", "why": "SHA-1 collision attacks are practical."},
    "NO_HSTS": {"points": 10, "title": "No Strict-Transport-Security header", "why": "The first request can be downgraded to plain HTTP."},
    "SHORT_HSTS": {"points": 5, "title": "HSTS max-age is under six months", "why": "A short window means the protection lapses."},
    "HSTS_INCONSISTENT": {"points": 5, "title": "Two reads of the HSTS header disagreed", "why": "Some edge nodes send the header and others do not, so a client gets different protection depending on which node answers."},
}

GRADE_BANDS = [(95, "A+"), (85, "A"), (70, "B"), (55, "C"), (40, "D"), (0, "F")]
WEAK_CIPHERS = "RC4:3DES:DES:NULL:EXPORT:aNULL:eNULL:MD5"
STANDARD_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
]


def grade_for(score: int) -> str:
    for floor, letter in GRADE_BANDS:
        if score >= floor:
            return letter
    return "F"


# ---------------------------------------------------------------------------
# Probing
# ---------------------------------------------------------------------------


def tls_connect(host, port, timeout, minimum=None, maximum=None, ciphers=None, seclevel=None):
    """Return (ok, info, error). One connection, nothing kept open."""
    ctx = ssl.create_default_context()
    if minimum is not None:
        ctx.minimum_version = minimum
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if maximum is not None:
        ctx.maximum_version = maximum
    if ciphers:
        try:
            ctx.set_ciphers(ciphers)
        except ssl.SSLError as exc:
            return False, {}, f"cipher list rejected: {exc}"
    if seclevel is not None:
        try:
            ctx.set_ciphers(f"DEFAULT@SECLEVEL={seclevel}")
        except ssl.SSLError:
            pass
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                info = {
                    "version": ss.version(),
                    "cipher": (ss.cipher() or [None])[0],
                    "bits": (ss.cipher() or [None, None, None])[2],
                    "cert": ss.getpeercert(),
                    "der_len": len(ss.getpeercert(binary_form=True) or b""),
                }
                return True, info, None
    except ssl.SSLCertVerificationError as exc:
        return False, {}, f"certificate verify failed: {exc.verify_message}"
    except ssl.SSLError as exc:
        return False, {}, f"tls error: {exc.reason or exc}"
    except (socket.timeout, OSError) as exc:
        return False, {}, f"connection error: {exc}"


def fetch_headers(host, port, timeout):
    """One HTTPS GET, headers only, to see what the server sends."""
    import http.client

    ctx = ssl.create_default_context()
    try:
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        conn.request("GET", "/", headers={"User-Agent": "kavacham/1.0"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        resp.read(2048)
        conn.close()
        return headers, None
    except Exception as exc:  # noqa: BLE001 - one network call, any failure is data
        return {}, str(exc)


def cert_facts(cert):
    if not cert:
        return {}
    not_after = cert.get("notAfter")
    expires_days = None
    if not_after:
        try:
            expiry = ssl.cert_time_to_seconds(not_after)
            expires_days = int((expiry - time.time()) // 86400)
        except ValueError:
            expires_days = None
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    subject = {k: v for tup in cert.get("subject", ()) for k, v in tup}
    issuer = {k: v for tup in cert.get("issuer", ()) for k, v in tup}
    return {
        "subject": subject.get("commonName", ""),
        "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
        "not_before": cert.get("notBefore"),
        "not_after": not_after,
        "days_left": expires_days,
        "sans": sans[:10],
        "san_count": len(sans),
    }


def key_bits(der):
    """Cheap structural read of the DER for RSA modulus size and signature algorithm."""
    facts = {"rsa_bits": None, "sig_alg": None}
    if not der:
        return facts
    # RSA public key: SEQUENCE, then INTEGER modulus; find 02 82 xx xx 00/… length
    marker = b"\x02\x82"
    idx = der.find(marker, 0, 400)
    if idx > 0 and idx + 4 < len(der):
        length = int.from_bytes(der[idx + 2:idx + 4], "big")
        bits = (length - 1) * 8 if der[idx + 4] == 0 else length * 8
        if 512 <= bits <= 16384:
            facts["rsa_bits"] = bits
    for name, oid in (
        ("sha1WithRSAEncryption", bytes.fromhex("2a864886f70d010105")),
        ("ecdsa-with-SHA1", bytes.fromhex("2a8648ce3d0401")),
        ("sha256WithRSAEncryption", bytes.fromhex("2a864886f70d01010b")),
        ("sha384WithRSAEncryption", bytes.fromhex("2a864886f70d01010c")),
        ("ecdsa-with-SHA256", bytes.fromhex("2a8648ce3d040302")),
    ):
        if oid in der:
            facts["sig_alg"] = name
            break
    return facts


def audit(host, port=443, timeout=8):
    findings = []
    result = {
        "host": host,
        "port": port,
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    ok, info, error = tls_connect(host, port, timeout)
    result["reachable"] = ok
    result["error"] = error
    if not ok:
        result["score"] = 0
        result["grade"] = "F"
        result["findings"] = [{"check": "UNREACHABLE", "title": "Could not complete a TLS handshake", "points": 100, "detail": error or ""}]
        return result

    result["version"] = info["version"]
    result["cipher"] = info["cipher"]
    result["bits"] = info["bits"]
    facts = cert_facts(info["cert"])
    # key facts come from a second connection so the DER bytes are in hand
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
        key = key_bits(der)
    except Exception:  # noqa: BLE001
        key = {"rsa_bits": None, "sig_alg": None}
    result["cert"] = facts
    result["key"] = key

    # chain validation is the default context's verdict, recorded separately
    result["chain_valid"] = True
    if error and "certificate verify failed" in (error or ""):
        result["chain_valid"] = False

    headers, header_error = fetch_headers(host, port, timeout)
    # A second read, because a load-balanced host can answer with different
    # headers on consecutive connections. paypal.com did exactly that on
    # 2026-12-27, which is why this check exists.
    headers2, _ = fetch_headers(host, port, timeout)
    result["headers"] = {k: headers.get(k, "") for k in STANDARD_HEADERS}
    result["header_error"] = header_error

    # probes
    # a weak cipher only counts if the server actually negotiated one of them
    weak_ok, weak_info, weak_err = tls_connect(
        host, port, timeout,
        minimum=ssl.TLSVersion.TLSv1,
        maximum=ssl.TLSVersion.TLSv1_2,
        ciphers=WEAK_CIPHERS,
        seclevel=0,
    )
    weak_cipher = (weak_info.get("cipher") or "")
    weak_markers = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5")
    result["weak_cipher_accepted"] = bool(weak_ok) and any(m in weak_cipher.upper() for m in weak_markers)
    result["weak_cipher"] = weak_cipher if result["weak_cipher_accepted"] else None
    result["weak_cipher_probe"] = weak_err if not weak_ok else weak_cipher

    # TLS 1.0 and 1.1 are probed as a ceiling, not as a minimum
    legacy_ok, legacy_info, legacy_err = tls_connect(
        host, port, timeout,
        minimum=ssl.TLSVersion.TLSv1,
        maximum=ssl.TLSVersion.TLSv1_1,
        ciphers="ALL:@SECLEVEL=0",
        seclevel=0,
    )
    legacy_version = (legacy_info.get("version") or "")
    result["tls10_11_accepted"] = bool(legacy_ok) and legacy_version in ("TLSv1", "TLSv1.1")
    result["legacy_version"] = legacy_version if result["tls10_11_accepted"] else None
    result["legacy_probe"] = legacy_err if not legacy_ok else legacy_version

    def add(check, detail):
        spec = RUBRIC[check]
        findings.append({"check": check, "title": spec["title"], "points": spec["points"], "why": spec["why"], "detail": detail})

    if result["tls10_11_accepted"]:
        add("TLS_BELOW_12", f"accepted {result['legacy_version']}")
    if result["weak_cipher_accepted"]:
        add("WEAK_CIPHER", f"accepted {result['weak_cipher']}")
    cipher = (result["cipher"] or "").upper()
    if cipher and not any(marker in cipher for marker in ("ECDHE", "DHE", "TLS_AES", "TLS_CHACHA20")):
        add("NO_FORWARD_SECRECY", cipher)
    days = facts.get("days_left")
    if days is not None and days < 0:
        add("CERT_EXPIRED", f"expired {abs(days)} days ago")
    elif days is not None and days <= 14:
        add("CERT_EXPIRING", f"{days} days left")
    if not result["chain_valid"]:
        add("CHAIN_INVALID", "the default trust store rejected the chain")
    bits = key.get("rsa_bits")
    if bits is not None and bits < 2048:
        add("WEAK_KEY", f"{bits}-bit RSA")
    if key.get("sig_alg") in ("sha1WithRSAEncryption", "ecdsa-with-SHA1"):
        add("SHA1_SIGNATURE", key["sig_alg"])
    hsts = headers.get("strict-transport-security", "")
    hsts2 = headers2.get("strict-transport-security", "") if headers2 is not None else hsts
    if hsts != hsts2:
        add("HSTS_INCONSISTENT", f"first read {hsts or 'absent'!r}, second read {hsts2 or 'absent'!r}")
    elif not hsts:
        add("NO_HSTS", "header absent")
    else:
        age = 0
        for part in hsts.split(";"):
            part = part.strip().lower()
            if part.startswith("max-age="):
                try:
                    age = int(part.split("=", 1)[1])
                except ValueError:
                    age = 0
        if age < 15552000:
            add("SHORT_HSTS", f"max-age={age}")

    score = score_from(findings)
    result["score"] = score
    result["grade"] = grade_for(score)
    result["findings"] = findings
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def render_text(results, stream=sys.stdout):
    for r in results:
        stream.write(f"\n{r['host']}:{r['port']}  grade {r['grade']}  score {r['score']}/100\n")
        if not r.get("reachable"):
            stream.write(f"  unreachable: {r.get('error')}\n")
            continue
        cert = r.get("cert", {})
        stream.write(f"  {r['version']} {r['cipher']} {r['bits']} bits, cert {cert.get('subject')} from {cert.get('issuer')}, {cert.get('days_left')} days left\n")
        for f in r["findings"]:
            stream.write(f"  -{f['points']:<3} {f['check']:<18} {f['title']} ({f['detail']})\n")
    graded = [r for r in results if r.get("reachable")]
    if graded:
        dist = {}
        for r in graded:
            dist[r["grade"]] = dist.get(r["grade"], 0) + 1
        stream.write(f"\n{len(results)} hosts, {len(graded)} reachable, grades " + ", ".join(f"{k}:{v}" for k, v in sorted(dist.items())) + "\n")



# ---------------------------------------------------------------------------
# MISP export. A TLS finding is worth sharing with the rest of a SOC's
# platform, so the audit converts to a MISP event: one attribute per finding,
# plus one per host that carries a finding, so an analyst can search by host.
# ---------------------------------------------------------------------------

MISP_ATTR_TYPES = {"hostname", "text"}


def to_misp(results, info=None):
    import uuid as _uuid

    def norm(f):
        if isinstance(f, str):
            spec = RUBRIC.get(f, {})
            return {"check": f, "detail": spec.get("title", ""), "points": spec.get("points", 0), "title": spec.get("title", f)}
        return f

    findings = [(r, norm(f)) for r in results if r.get("reachable") for f in r.get("findings", [])]
    attrs = []
    for r, f in findings:
        attrs.append({
            "uuid": str(_uuid.uuid4()),
            "category": "Network activity",
            "type": "hostname",
            "value": r["host"],
            "to_ids": False,
            "comment": f"kavacham grade {r['grade']} ({r['score']}/100)",
            "Tag": [{"name": f"kavacham:{f['check']}"}],
        })
        attrs.append({
            "uuid": str(_uuid.uuid4()),
            "category": "Network activity",
            "type": "text",
            "value": f"{f['check']}: {f['detail']}",
            "to_ids": False,
            "comment": f"{r['host']} -{f['points']} {f['title']}",
            "Tag": [{"name": f"kavacham:{f['check']}"}],
        })
    hosts = sorted({r["host"] for r, _ in findings})
    return {
        "Event": {
            "uuid": str(_uuid.uuid4()),
            "info": info or f"kavacham TLS audit: {len(findings)} findings on {len(hosts)} hosts",
            "distribution": "0",
            "threat_level_id": "4",
            "analysis": "2",
            "Attribute": attrs,
            "Tag": [{"name": "tlp:white"}, {"name": "kavacham"}],
        }
    }


def verify_misp(event):
    """Read the export back and check it says what it should."""
    checks = []
    ev = (event or {}).get("Event") or {}
    attrs = ev.get("Attribute") or []
    checks.append(("event has uuid", bool(ev.get("uuid"))))
    checks.append(("event has info", bool(ev.get("info"))))
    checks.append(("attributes present", len(attrs) > 0))
    checks.append(("every attribute has a uuid", all(a.get("uuid") for a in attrs)))
    checks.append(("types are MISP types", all(a.get("type") in MISP_ATTR_TYPES for a in attrs)))
    checks.append(("values are non-empty", all(str(a.get("value", "")).strip() for a in attrs)))
    checks.append(("hosts are hostnames", all(a["value"] == a["value"].strip() and " " not in a["value"] for a in attrs if a.get("type") == "hostname")))
    hosts = [a["value"] for a in attrs if a.get("type") == "hostname"]
    checks.append(("one hostname attribute per finding", len(hosts) == sum(1 for a in attrs if a.get("type") == "text")))
    return checks


def cmd_misp(args):
    with open(args.source, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    results = doc.get("results", doc if isinstance(doc, list) else [])
    event = to_misp(results)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(event, fh, indent=2)
        fh.write("\n")
    back = json.load(open(args.out, encoding="utf-8"))
    checks = verify_misp(back)
    passed = sum(1 for _, ok in checks if ok)
    attrs = back["Event"]["Attribute"]
    summary = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source": os.path.basename(args.source),
        "event_info": back["Event"]["info"],
        "attributes": len(attrs),
        "attributes_by_type": {t: sum(1 for a in attrs if a["type"] == t) for t in sorted({a["type"] for a in attrs})},
        "hosts_with_findings": sorted({a["value"] for a in attrs if a["type"] == "hostname"}),
        "checks": [{"check": name, "ok": ok} for name, ok in checks],
        "checks_passed": passed,
        "checks_total": len(checks),
    }
    if args.summary:
        with open(args.summary, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
            fh.write("\n")
    for name, ok in checks:
        print(("ok   " if ok else "FAIL ") + name)
    print(f"{passed}/{len(checks)} checks, {len(attrs)} attributes, {len(summary['hosts_with_findings'])} hosts")
    return 0 if passed == len(checks) else 1



def score_from(findings):
    """The whole grading rule: 100 minus the deductions, floored at 0."""
    return max(0, 100 - sum(f["points"] for f in findings))


SELFTEST_CASES = [
    # (checks, expected score, expected grade)
    ([], 100, "A+"),
    (["SHORT_HSTS"], 95, "A+"),
    (["NO_HSTS", "NO_HSTS"], 80, "B"),
    (["TLS_BELOW_12", "NO_HSTS"], 60, "C"),
    (["TLS_BELOW_12", "WEAK_CIPHER"], 45, "D"),
    (["CHAIN_INVALID", "CERT_EXPIRED"], 10, "F"),
    (["CHAIN_INVALID", "CERT_EXPIRED", "TLS_BELOW_12", "WEAK_CIPHER"], 0, "F"),
]


def cmd_selftest(args):
    """Grade synthetic finding sets offline, so CI needs no network."""
    failures = 0
    for checks, want_score, want_grade in SELFTEST_CASES:
        findings = [{"check": c, "points": RUBRIC[c]["points"]} for c in checks]
        score = score_from(findings)
        grade = grade_for(score)
        ok = score == want_score and grade == want_grade
        if not ok:
            failures += 1
        print(("ok   " if ok else "FAIL ") + f"{'+'.join(checks) or 'no findings'} -> {score} {grade}" +
              ("" if ok else f" (wanted {want_score} {want_grade})"))
    bands_ok = [letter for _, letter in GRADE_BANDS] == ["A+", "A", "B", "C", "D", "F"]
    if not bands_ok:
        failures += 1
    print(("ok   " if bands_ok else "FAIL ") + "grade bands are ordered highest first")
    print(f"{len(SELFTEST_CASES) + 1 - failures}/{len(SELFTEST_CASES) + 1} cases pass")
    return 0 if failures == 0 else 1

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="kavacham", description="TLS configuration auditor with a published rubric.")
    ap.add_argument("--version", action="version", version=f"kavacham {VERSION}")
    sub = ap.add_subparsers(dest="command")

    a = sub.add_parser("audit", help="audit one host or a list")
    a.add_argument("hosts", nargs="*", help="host or host:port")
    a.add_argument("--hosts-file", default=None, help="file with one host per line")
    a.add_argument("--json", action="store_true")
    a.add_argument("--out", default=None)
    a.add_argument("--csv", default=None)
    a.add_argument("--timeout", type=int, default=8)
    a.add_argument("--fail-on", default=None, choices=["A+", "A", "B", "C", "D", "F"])
    a.set_defaults(func=cmd_audit)

    m = sub.add_parser("misp", help="convert an audit result file to a MISP event and read it back")
    m.add_argument("--from", dest="source", required=True, help="JSON from audit --out, or results/measurement.json")
    m.add_argument("--out", default="results/misp-event.json")
    m.add_argument("--summary", default=None, help="write a JSON summary of the read-back checks here")
    m.set_defaults(func=cmd_misp)

    st = sub.add_parser("selftest", help="grade synthetic finding sets offline")
    st.set_defaults(func=cmd_selftest)

    r = sub.add_parser("rubric", help="print the grading rubric")
    r.set_defaults(func=cmd_rubric)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    return args.func(args)


def cmd_audit(args):
    targets = list(args.hosts)
    if args.hosts_file:
        with open(args.hosts_file, "r", encoding="utf-8") as fh:
            targets.extend(line.strip() for line in fh if line.strip() and not line.startswith("#"))
    if not targets:
        sys.stderr.write("kavacham: give at least one host\n")
        return 2
    results = []
    for target in targets:
        host, _, port = target.partition(":")
        results.append(audit(host, int(port) if port else 443, args.timeout))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump({"tool": f"kavacham {VERSION}", "results": results}, fh, indent=2)
            fh.write("\n")
    if args.csv:
        with open(args.csv, "w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["host", "port", "grade", "score", "version", "cipher", "days_left", "findings"])
            for r in results:
                writer.writerow([r["host"], r["port"], r["grade"], r["score"], r.get("version", ""), r.get("cipher", ""),
                                 (r.get("cert") or {}).get("days_left", ""), ";".join(f["check"] for f in r["findings"])])
    if args.json:
        json.dump({"tool": f"kavacham {VERSION}", "results": results}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        render_text(results)
    if args.fail_on:
        order = ["F", "D", "C", "B", "A", "A+"]
        floor = order.index(args.fail_on)
        if any(order.index(r["grade"]) < floor for r in results):
            return 1
    return 0


def cmd_rubric(args):
    print(json.dumps({k: {"points": v["points"], "title": v["title"], "why": v["why"]} for k, v in RUBRIC.items()}, indent=2))
    print("\nbands: " + ", ".join(f"{letter}>={floor}" for floor, letter in GRADE_BANDS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
