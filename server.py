#!/usr/bin/env python3
"""server.py - the small public API behind kavacham's "Use now" button.

It runs the same kavacham.audit() the CLI runs, on a host the visitor supplies,
and returns the graded result. Nothing is pre-computed and nothing is stored:
the request carries a host, the response carries what the probe saw, and the
host is not logged.

Guard rails, because this is a public endpoint that opens outbound connections:
  * only port 443, and only a hostname: IP literals are refused, so a visitor
    cannot aim the auditor at an address directly
  * the name is resolved once, refused if any address is private, and the probes
    then connect to those checked addresses rather than resolving again
  * per-client rate limits, plus a cap on audits running at once
  * the host is never written to a log line

    python3 server.py            # listens on $PORT, default 8000

Environment:
    PORT               port to listen on (Render sets this)
    RENDER_GIT_COMMIT  the commit being served, reported in every response
    KAVACHAM_ORIGIN    allowed browser origin, default *
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kavacham  # noqa: E402

PORT = int(os.environ.get("PORT", "8000"))
COMMIT = os.environ.get("RENDER_GIT_COMMIT", "")[:12] or "unknown"
ORIGIN = os.environ.get("KAVACHAM_ORIGIN", "*")
AUDIT_TIMEOUT = int(os.environ.get("KAVACHAM_TIMEOUT", "5"))
MAX_CONCURRENT = int(os.environ.get("KAVACHAM_CONCURRENCY", "4"))
PER_MINUTE = int(os.environ.get("KAVACHAM_PER_MINUTE", "6"))
PER_HOUR = int(os.environ.get("KAVACHAM_PER_HOUR", "60"))

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9\-_.]*[A-Za-z0-9])?$")

_slots = threading.Semaphore(MAX_CONCURRENT)
_hits: dict[str, deque] = {}
_hits_lock = threading.Lock()


MAX_CLIENTS = 4096


def rate_limited(client: str) -> str | None:
    """Return a reason when this client has had enough, else None."""
    now = time.time()
    with _hits_lock:
        if len(_hits) > MAX_CLIENTS:
            # the forwarded address is a header the client can set, so the table
            # is attacker-growable: drop the clients with nothing in the last
            # hour instead of carrying them for the life of the process
            for key in [k for k, v in _hits.items() if not v or now - v[-1] > 3600]:
                del _hits[key]
            if len(_hits) > MAX_CLIENTS:
                _hits.clear()
        q = _hits.setdefault(client, deque())
        while q and now - q[0] > 3600:
            q.popleft()
        last_minute = sum(1 for t in q if now - t <= 60)
        if last_minute >= PER_MINUTE:
            return f"at most {PER_MINUTE} audits a minute"
        if len(q) >= PER_HOUR:
            return f"at most {PER_HOUR} audits an hour"
        q.append(now)
    return None


def resolve_public(host: str) -> tuple[list[str] | None, str | None]:
    """The checked addresses to probe, or why this name is not safe to probe.

    The addresses are returned, not just approved: the probes connect to these
    and never resolve the name again, so a name that answers with a public
    address here and a private one a moment later gets nothing probed at all.
    """
    if host.lower() in ("localhost",) or host.lower().endswith((".local", ".internal", ".localhost")):
        return None, "that name is not a public host"
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return None, "that name does not resolve"
    addresses = []
    for info in infos:
        address = info[4][0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None, "that name resolved to something unreadable"
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return None, "that name resolves to a private address, which this endpoint will not probe"
        if address not in addresses:
            addresses.append(address)
    return (addresses, None) if addresses else (None, "that name does not resolve")


def check_host(raw: str) -> tuple[str | None, str | None]:
    host = (raw or "").strip().lower()
    if not host:
        return None, "give a host, for example github.com"
    host = kavacham.normalize_target(host)[0]
    if not host or len(host) > 253 or not HOST_RE.match(host):
        return None, "that does not look like a hostname"
    if host.replace(".", "").isdigit():
        return None, "give a hostname, not an IP address"
    return host, None


class Handler(BaseHTTPRequestHandler):
    server_version = "kavacham"
    sys_version = ""

    def log_message(self, *args):  # the submitted host is never written to a log
        pass

    def _client_key(self) -> str:
        """Who to rate limit.

        Behind Render's proxy every connection comes from the same internal
        address, so keying on client_address would put every visitor in one
        bucket: the sixth audit of the minute by anyone would lock out
        everybody. The forwarded address is the visitor; it is only trusted
        because this process is meant to sit behind that proxy, which
        KAVACHAM_BEHIND_PROXY=0 turns off for a direct run.
        """
        if os.environ.get("KAVACHAM_BEHIND_PROXY", "1") == "1":
            forwarded = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
            if forwarded:
                return forwarded
        return self.client_address[0]

    def _send(self, code: int, body: dict):
        # 204 carries no body; sending one is a spec violation a proxy is
        # entitled to reject
        payload = b"" if code == 204 else json.dumps(body, indent=1).encode()
        self.send_response(code)
        if payload:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Access-Control-Allow-Origin", ORIGIN)
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_OPTIONS(self):  # noqa: N802
        self._send(204, {})

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            return self._send(200, {"ok": True, "serving_commit": COMMIT})
        if parsed.path == "/":
            return self._send(200, {
                "name": "kavacham",
                "version": kavacham.VERSION,
                "serving_commit": COMMIT,
                "what": "TLS configuration audit against a published rubric",
                "use": "/audit?host=example.org",
                "limits": f"{PER_MINUTE}/minute, {PER_HOUR}/hour, port 443 only",
            })
        if parsed.path == "/audit":
            host_param = (parse_qs(parsed.query).get("host") or [""])[0]
            return self._audit(host_param)
        return self._send(404, {"error": "no such path", "paths": ["/", "/health", "/audit?host="]})

    def do_POST(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/audit":
            return self._send(404, {"error": "no such path"})
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 4096)
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self._send(400, {"error": "send JSON like {\"host\": \"example.org\"}"})
        return self._audit(str(body.get("host", "")))

    def _audit(self, raw_host: str):
        host, problem = check_host(raw_host)
        if problem:
            return self._send(400, {"error": problem, "serving_commit": COMMIT})
        reason = rate_limited(self._client_key())
        if reason:
            return self._send(429, {"error": f"rate limited: {reason}", "serving_commit": COMMIT})
        addresses, blocked = resolve_public(host)
        if blocked:
            return self._send(400, {"error": blocked, "serving_commit": COMMIT})
        if not _slots.acquire(blocking=False):
            return self._send(503, {"error": "the auditor is busy, try again in a moment", "serving_commit": COMMIT})
        try:
            result = kavacham.audit(host, 443, AUDIT_TIMEOUT, addresses=addresses)
        except Exception as exc:  # noqa: BLE001 - the visitor gets the reason, not a stack trace
            return self._send(500, {"error": f"audit failed: {type(exc).__name__}", "serving_commit": COMMIT})
        finally:
            _slots.release()
        result["serving_commit"] = COMMIT
        # the page quotes a limit; let it quote the one this process is running
        # with rather than the default it was written against
        result["limits"] = f"{PER_MINUTE} audits a minute, {PER_HOUR} an hour, port 443 only"
        result["rubric"] = {k: {"points": v["points"], "title": v["title"]} for k, v in kavacham.RUBRIC.items()}
        return self._send(200, result)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def main():
    server = Server(("0.0.0.0", PORT), Handler)
    print(f"kavacham api on :{PORT}, serving commit {COMMIT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
