#!/usr/bin/env python3
"""controls.py - the contract for every check: one input built to fire it, one
built not to.

A measurement over real hosts cannot tell a working check from a dead one: both
print "no finding". So each check in the rubric gets a control whose answer is
known before it runs. Most controls are local servers started here, with the
certificate, the protocol ceiling, the cipher list and the HSTS header chosen on
purpose, so the answer does not depend on the internet being in the mood. The
badssl hosts stay as the real-world layer.

A check with no control that fires is published as unproven, with the reason,
instead of being counted as working.

    python3 controls.py [--out results/controls.json]
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kavacham  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")

CERT_CHECKS = ["CERT_EXPIRED", "CERT_EXPIRING", "CHAIN_INVALID", "SHA1_SIGNATURE", "WEAK_KEY"]
HSTS_CHECKS = ["NO_HSTS", "SHORT_HSTS", "HSTS_INCONSISTENT"]


class Handler(BaseHTTPRequestHandler):
    """Answers one GET, with the HSTS header the server was told to send."""

    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler's name
        mode = self.server.hsts_mode
        header = None
        if mode == "good":
            header = "max-age=31536000; includeSubDomains"
        elif mode == "short":
            header = "max-age=100"
        elif mode == "alternate":
            with self.server.counter_lock:
                self.server.counter += 1
                first = self.server.counter % 2 == 1
            header = "max-age=31536000" if first else None
        body = b"ok"
        self.send_response(200)
        if header:
            self.send_header("Strict-Transport-Security", header)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # a control exists to be probed with handshakes that fail on purpose
        pass


def serve(cert="valid", minimum=None, maximum=None, hsts="absent", ciphers=None, seclevel=None):
    """A local TLS server whose answer is chosen here, not by the internet."""
    server = ControlServer(("127.0.0.1", 0), Handler)
    server.hsts_mode = hsts
    server.counter = 0
    server.counter_lock = threading.Lock()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # a 1024-bit control key is refused at the default security level, which is
    # the point of that control, so the server is allowed to hold it
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    context.load_cert_chain(os.path.join(FIXTURES, cert + ".pem"), os.path.join(FIXTURES, cert + ".key"))
    if minimum is not None:
        context.minimum_version = minimum
    if maximum is not None:
        context.maximum_version = maximum
    spec = kavacham.build_cipher_spec(ciphers, seclevel)
    if spec:
        context.set_ciphers(spec)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


TLSv1 = ssl.TLSVersion.TLSv1
TLSv1_1 = ssl.TLSVersion.TLSv1_1
TLSv1_2 = ssl.TLSVersion.TLSv1_2

LEGACY_CIPHER = "DES-CBC3-SHA"


def legacy_cipher_reason():
    """None when this OpenSSL can offer 3DES, else why the control cannot run.

    The check claims to catch RC4, 3DES, DES, NULL and EXPORT. Ubuntu's OpenSSL 3
    builds only the NULL family, so on that interpreter the check is proven on
    NULL alone. This control offers a 3DES-only server, which needs an OpenSSL
    that still builds 3DES: it runs where one exists, and where one does not the
    skip is recorded with its reason rather than counted as a pass.
    """
    global LEGACY_CIPHER
    try:
        probe = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        probe.set_ciphers("ALL:@SECLEVEL=0")
        suites = [c["name"] for c in probe.get_ciphers() if "3DES" in c["name"]]
    except ssl.SSLError as exc:
        return f"this OpenSSL ({ssl.OPENSSL_VERSION}) refused the cipher list: {exc}"
    if not suites:
        return (f"this OpenSSL ({ssl.OPENSSL_VERSION}) builds no 3DES suite, so the legacy "
                f"family cannot be offered here")
    # name the suite rather than the keyword: the keyword table differs between
    # OpenSSL versions, the suite name does not
    LEGACY_CIPHER = suites[0]
    return None


# label, how to make the target, checks that must fire, checks that must stay quiet
CASES = [
    # A server that will not go above TLS 1.1 refuses TLS 1.2 and above: that is F with the
    # cause named, not a C. The same server is the control for both checks.
    ("local: server pinned below TLS 1.2",
     ("local", dict(minimum=TLSv1, maximum=TLSv1_1, seclevel=0)),
     ["TLS_BELOW_12", "REFUSES_TLS12"], []),
    ("local: server pinned at TLS 1.2",
     ("local", dict(minimum=TLSv1_2)),
     [], ["TLS_BELOW_12", "REFUSES_TLS12"]),
    ("local: no HSTS header",
     ("local", dict(hsts="absent")),
     ["NO_HSTS"], []),
    ("local: HSTS max-age=100",
     ("local", dict(hsts="short")),
     ["SHORT_HSTS"], []),
    ("local: HSTS header on one connection and not the next",
     ("local", dict(hsts="alternate")),
     ["HSTS_INCONSISTENT"], []),
    ("local: HSTS max-age one year",
     ("local", dict(hsts="good")),
     [], HSTS_CHECKS),
    ("local: RSA-1024 certificate",
     ("local", dict(cert="weakkey")),
     ["WEAK_KEY"], []),
    ("local: certificate expiring in five days",
     ("local", dict(cert="expiring")),
     ["CERT_EXPIRING"], []),
    ("local: SHA-1 signed leaf",
     ("local", dict(cert="sha1")),
     ["SHA1_SIGNATURE"], []),
    ("local: static-RSA suite only",
     ("local", dict(ciphers="AES128-SHA", seclevel=0, maximum=TLSv1_2)),
     ["NO_FORWARD_SECRECY"], []),
    ("local: a server that only speaks a NULL cipher",
     ("local", dict(ciphers="NULL", seclevel=0, maximum=TLSv1_2)),
     ["WEAK_CIPHER"], []),
    ("local: a 90-day self-signed certificate",
     ("local", dict(cert="valid", hsts="good")),
     ["CHAIN_INVALID"], ["CERT_EXPIRED", "CERT_EXPIRING", "SHA1_SIGNATURE", "WEAK_KEY"]),
    ("local: certificate that expired in 2015",
     ("local", dict(cert="expired")),
     ["CERT_EXPIRED"], []),
    ("github.com: a host that grades A+",
     ("remote", "github.com"),
     [], CERT_CHECKS + ["TLS_BELOW_12"] + HSTS_CHECKS),
]

# Cases that need something the interpreter may not have. A skip is recorded with
# its reason and printed; --require-legacy-ciphers turns a skip into a failure, so
# the CI job that promises this proof cannot pass without it.
OPTIONAL_CASES = [
    ("local: a server that only speaks 3DES",
     ("local", dict(ciphers=LEGACY_CIPHER, seclevel=0, maximum=TLSv1_2)),
     ["WEAK_CIPHER"], [], legacy_cipher_reason),
]


def print_markdown(path):
    """The README table, generated from the last run so it cannot drift."""
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    rows = doc["controls"]
    print("| check | input built to fire it | input that must stay quiet |")
    print("| --- | --- | --- |")
    for check in kavacham.RUBRIC:
        fires = [r["control"] for r in rows if check in r["expected_to_fire"] and check in r["fired"]]
        quiet = [r["control"] for r in rows if check in r["must_stay_quiet"] and check not in r["fired"]]
        if not fires:
            print(f"| `{check}` | **unproven** — no control makes it fire | — |")
            continue
        print(f"| `{check}` | {fires[0].replace('local: ', '')} | {'; '.join(q.replace('local: ', '') for q in quiet) or '—'} |")
    print()
    skipped = [r for r in rows if r.get("pass") is None]
    print(f"{doc['controls_passed']} of {doc['controls_total']} controls passed"
          + (f", {len(skipped)} skipped (this OpenSSL builds no cipher it needs)" if skipped else "")
          + f", {doc['checks_proven']} of {doc['checks_total']} checks proven, {doc['elapsed_s']} s. "
          f"Generated {doc['generated']}.")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results", "controls.json"))
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--require-legacy-ciphers", action="store_true",
                    help="fail if the 3DES control cannot run here, instead of recording a skip")
    ap.add_argument("--markdown", action="store_true",
                    help="print the README table from results/controls.json instead of running the controls")
    args = ap.parse_args()

    if args.markdown:
        return print_markdown(args.out)

    started = time.time()
    rows = []
    servers = []
    try:
        planned = [(label, how, must_fire, must_not, None) for label, how, must_fire, must_not in CASES]
        planned += [(label, how, must_fire, must_not, requires)
                    for label, how, must_fire, must_not, requires in OPTIONAL_CASES]
        for label, how, must_fire, must_not, requires in planned:
            if requires:
                reason = requires()
                if reason:
                    rows.append({
                        "control": label,
                        "target": "",
                        "expected_to_fire": must_fire,
                        "must_stay_quiet": must_not,
                        "fired": [],
                        "grade": None,
                        "score": None,
                        "pass": None,
                        "skipped": reason,
                        "missing": [],
                        "false_positives": [],
                    })
                    continue
            if how[0] == "local":
                server = serve(**how[1])
                servers.append(server)
                host, port = "127.0.0.1", server.server_address[1]
            else:
                host, port = how[1], 443
            result = kavacham.audit(host, port, args.timeout)
            fired = {f["check"] for f in result.get("findings", [])}
            missing = [c for c in must_fire if c not in fired]
            noise = [c for c in must_not if c in fired]
            rows.append({
                "control": label,
                "target": f"{host}:{port}",
                "expected_to_fire": must_fire,
                "must_stay_quiet": must_not,
                "fired": sorted(fired),
                "grade": result.get("grade"),
                "score": result.get("score"),
                "pass": not missing and not noise,
                "missing": missing,
                "false_positives": noise,
            })
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()

    checks = {}
    for check in kavacham.RUBRIC:
        fired_on = [r["control"] for r in rows if check in r["expected_to_fire"] and check in r["fired"]]
        quiet_on = [r["control"] for r in rows if check in r["must_stay_quiet"] and check not in r["fired"]]
        if not fired_on:
            reason = "no control on this build makes it fire"
            if check == "WEAK_CIPHER":
                reason += f" (this OpenSSL can offer {kavacham.weak_suites_offered()} weak suites)"
            checks[check] = {"proven": False, "reason": reason, "fired_on": [], "quiet_on": quiet_on}
        else:
            checks[check] = {
                "proven": True,
                "reason": f"fires on {len(fired_on)} control(s)" + (f", quiet on {len(quiet_on)}" if quiet_on else ""),
                "fired_on": fired_on,
                "quiet_on": quiet_on,
            }

    proven = sum(1 for c in checks.values() if c["proven"])
    ran = [r for r in rows if r.get("pass") is not None]
    skipped = [r for r in rows if r.get("pass") is None]
    passed = sum(1 for r in ran if r["pass"])
    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": {"name": "kavacham", "version": kavacham.VERSION},
        "controls_passed": passed,
        # Every control the suite has, including the ones that did not run. It used to be len(ran),
        # so the page said "14 of 14 controls pass (1 skipped)" - a total that excluded the skip it
        # was reporting, which a reader can only resolve by guessing whether 13 of 14 passed or 14
        # of 15 did. Three facts, three numbers.
        "controls_total": len(rows),
        "controls_skipped": len(skipped),
        "checks_proven": proven,
        "checks_total": len(checks),
        "elapsed_s": round(time.time() - started, 1),
        "checks": checks,
        "controls": rows,
        "note": "local controls are servers started by this script with a chosen certificate, protocol ceiling, cipher list and HSTS header; badssl and github.com are the real-world layer",
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)
        fh.write("\n")

    for r in rows:
        if r.get("pass") is None:
            print(f"SKIP  {r['control']:<52} {r.get('skipped') or 'not run'}")
            continue
        state = "pass  " if r["pass"] else "FAIL  "
        detail = ", ".join(r["fired"]) or "nothing fired"
        print(f"{state}{r['control']:<52} {detail}")
    for check, info in checks.items():
        print(("proven    " if info["proven"] else "UNPROVEN  ") + f"{check:<20} {info['reason']}")
    print(f"{passed}/{len(rows)} controls passed"
          + (f", {len(skipped)} skipped" if skipped else "")
          + f", {proven}/{len(checks)} checks proven, {out['elapsed_s']} s")
    if skipped and args.require_legacy_ciphers:
        print("FAILED: --require-legacy-ciphers was given and these controls could not run:")
        for r in skipped:
            print(f"  {r['control']}: {r.get('skipped')}")
        return 1
    return 0 if passed == len(ran) else 1


if __name__ == "__main__":
    sys.exit(main())
