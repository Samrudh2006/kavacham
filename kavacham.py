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
import base64
import http.client
import calendar
import csv
import json
import os
import socket
import ssl
import sys
import time
import warnings
from concurrent.futures import ThreadPoolExecutor

warnings.filterwarnings("ignore", category=DeprecationWarning)

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# The rubric. Every deduction is here, with the reason, so the grade is a
# published rule and not an opinion.
# ---------------------------------------------------------------------------

RUBRIC = {
    "TLS_BELOW_12": {"points": 30, "title": "TLS 1.0 or 1.1 accepted", "why": "Both are deprecated and both still allow old attack paths."},
    "REFUSES_TLS12": {"points": 100, "title": "Refuses TLS 1.2 and above", "why": "A host that will not negotiate a current protocol version can only be reached by a deprecated one. That is worse than accepting a legacy version alongside TLS 1.2, because there is no modern path in at all."},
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


def build_cipher_spec(ciphers=None, seclevel=None):
    """One OpenSSL cipher string, with the security level riding inside it.

    A second ctx.set_ciphers() call replaces the first one outright, which is
    how the weak-cipher probe once ended up offering no weak cipher at all:
    the list was set, then overwritten by DEFAULT@SECLEVEL=0. Everything has
    to go into a single string.
    """
    base = (ciphers or "").strip()
    if seclevel is None:
        return base or None
    base = ":".join(p for p in base.split(":") if p and not p.upper().startswith("@SECLEVEL"))
    if not base:
        base = "DEFAULT"
    return f"{base}:@SECLEVEL={seclevel}"


def open_socket(host, port, timeout, addresses=None):
    """Open a TCP connection, optionally to addresses already checked.

    A caller that has resolved a name and decided the addresses are safe needs
    the connection to go to those addresses, not to whatever the name resolves
    to a second time: a name whose answer changes between the check and the
    connect is how a public endpoint gets talked into probing a private one.
    """
    if not addresses:
        return socket.create_connection((host, port), timeout=timeout)
    # Try each checked address, and report the first one's failure when all fail:
    # the first is the address an ordinary client would have used, so its error is
    # the one that explains the host. Reporting the last attempt instead told a
    # visitor "Network is unreachable" (a route-less IPv6 attempt) about a host
    # whose real answer was that its primary address timed out.
    first_error = None
    tried = 0
    for address in addresses:
        tried += 1
        try:
            return socket.create_connection((address, port), timeout=timeout)
        except OSError as exc:
            if first_error is None:
                first_error = exc
    if first_error is None:
        raise OSError("no address to connect to")
    if tried > 1:
        raise OSError(f"{first_error} (tried {tried} addresses)")
    raise first_error


NOT_GRADED_KINDS = ("no_handshake", "unreachable", "probe_no_answer", "chain_unverified")


def set_not_graded(result, kind, reason):
    """The one place a result is marked ungraded, and the only place the kind is set.

    The kind is a closed set because "not graded" stands for several different facts - the host
    never answered, the host could not be reached at all, one probe got no answer - and a reader
    or a guard must be able to tell them apart without parsing the sentence.
    """
    if kind not in NOT_GRADED_KINDS:
        raise ValueError("unknown not-graded kind %r; the set is %s" % (kind, ", ".join(NOT_GRADED_KINDS)))
    result["graded"] = False
    result["score"] = None
    result["grade"] = None
    result["not_graded"] = reason
    result["not_graded_kind"] = kind
    return result


def aggregate_legacy(attempts):
    """Combine repeated legacy handshake attempts into one state.

    One attempt is not evidence. tls-v1-0.badssl.com - a host whose only purpose is accepting
    TLS 1.0 - came back "refused" often enough to grade it A, because a single handshake that
    fails for a transient reason is indistinguishable from a real refusal. For a risk check the
    asymmetry is the other way: if any attempt completes a legacy handshake, the host accepts
    legacy TLS, full stop. Only when none succeed does "refused" mean anything, and a single
    timeout among them is enough to say the probe could not tell.
    """
    states = [legacy_state_of(ok, info, err) for ok, info, err in attempts]
    if "accepted" in states:
        return "accepted"
    if "no_answer" in states:
        return "no_answer"
    return "refused"


def legacy_state_of(legacy_ok, legacy_info, legacy_err):
    """accepted / refused / no_answer, from the legacy handshake attempt."""
    version = (legacy_info or {}).get("version") or ""
    if legacy_ok and version in ("TLSv1", "TLSv1.1"):
        return "accepted"
    if not legacy_ok and error_kind(legacy_err) == "no_answer":
        return "no_answer"
    return "refused"


def refuses_modern(primary_ok, verify_class, error, legacy_state, legacy_version, weak_ok, weak_version):
    """Did the host positively refuse TLS 1.2 and above?

    A refused handshake is a fact about the host, not an absence of evidence: the client offered
    TLS 1.2 and above with a current cipher list and the host said no. If an older probe then
    completed, the host has been observed to do something insecure - the only way in is a
    deprecated protocol - and that is F, with the versions it would accept named.

    Returns the detail string, or None when the condition does not hold. Pure, so the rule can be
    tested without a network.
    """
    if primary_ok or verify_class:
        return None
    if error_kind(error) != "refused":
        return None
    accepted = []
    if legacy_state == "accepted" and legacy_version in ("TLSv1", "TLSv1.1"):
        accepted.append(legacy_version)
    # the weak probe offers TLS 1.0 through 1.2, so a success at 1.2 would contradict the
    # refusal; only a success below 1.2 is evidence of the same fact
    if weak_ok and weak_version in ("TLSv1", "TLSv1.1") and weak_version not in accepted:
        accepted.append(weak_version)
    if not accepted:
        return None
    return ("refused TLS 1.2 and above; the handshake completed only at " + ", ".join(accepted))


def chain_is_unverified(primary_ok, verify_class, error):
    """Is the chain unverified *because no trusted handshake got an answer*?

    Only then. A refusal is a verdict about the host - the rubric grades it F and names the
    cause - and a verify error is the trust store saying no. Neither is an absence, so neither
    may be reported as "could not check".
    """
    return (not primary_ok) and (not verify_class) and error_kind(error) == "no_answer"


def apply_undetermined(result, findings):
    """A finding that says the tool could not tell means the host is not graded.

    Kept as a function so a test can feed a synthetic no_answer finding through exactly the
    decision the audit makes, rather than relying on the network to reproduce a flake.
    """
    if any(f.get("check") == "TLS_BELOW_12_UNKNOWN" for f in findings):
        set_not_graded(result, "probe_no_answer",
                       "the legacy-protocol probe got no answer, so TLS 1.0/1.1 acceptance "
                       "could not be determined")
        return True
    return False


def error_kind(error):
    """What a failed handshake actually means.

    "the host refused" and "the host did not answer" are different facts, and only the first
    justifies a grade. A probe that times out and is read as "not accepted" scores a host clean
    on no evidence - tls-v1-0.badssl.com graded A one run in seven until this existed.
    """
    text = str(error or "").lower()
    if not text:
        return "unknown"
    if "timed out" in text or "timeout" in text:
        return "no_answer"
    if "tls error" in text or "certificate verify failed" in text:
        return "refused"
    if "refused" in text or "reset" in text:
        return "refused"
    if "name or service not known" in text or "nodename" in text or "unreachable" in text:
        return "unreachable"
    return "unknown"


def tls_connect(host, port, timeout, minimum=None, maximum=None, ciphers=None, seclevel=None, insecure=False,
                addresses=None):
    """Return (ok, info, error). One connection, nothing kept open."""
    ctx = ssl.create_default_context()
    if insecure or minimum is not None:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if minimum is not None:
        ctx.minimum_version = minimum
    if maximum is not None:
        ctx.maximum_version = maximum
    spec = build_cipher_spec(ciphers, seclevel)
    if spec:
        try:
            ctx.set_ciphers(spec)
        except ssl.SSLError as exc:
            return False, {}, f"cipher list rejected: {exc}"
    try:
        with open_socket(host, port, timeout, addresses) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True) or b""
                info = {
                    "version": ss.version(),
                    "cipher": (ss.cipher() or [None])[0],
                    "bits": (ss.cipher() or [None, None, None])[2],
                    "cert": ss.getpeercert(),
                    "der": der,
                    "der_len": len(der),
                    "chain": peer_chain(ss)[0],
                    "chain_note": peer_chain(ss)[1],
                }
                return True, info, None
    except ssl.SSLCertVerificationError as exc:
        return False, {}, f"certificate verify failed: {exc.verify_message}"
    except ssl.SSLError as exc:
        return False, {}, f"tls error: {exc.reason or exc}"
    except (socket.timeout, OSError) as exc:
        return False, {}, f"connection error: {exc}"


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a checked address and still sends the name.

    The name goes in SNI and in certificate verification; only the TCP connect
    uses the pinned address.
    """

    def __init__(self, host, port, timeout, context, addresses):
        super().__init__(host, port, timeout=timeout, context=context)
        self._addresses = addresses

    def connect(self):
        sock = open_socket(self.host, self.port, self.timeout, self._addresses)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch_headers(host, port, timeout, insecure=False, addresses=None):
    """One HTTPS GET, headers only, to see what the server sends.

    The header read does not verify the chain on purpose: the chain verdict is
    decided by the handshake, and a host with an expired or self-signed
    certificate still sends (or omits) an HSTS header. Reading it through a
    verifying context would turn "this certificate is bad" into a false
    NO_HSTS.
    """
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        conn = (http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
                if not addresses else _PinnedHTTPSConnection(host, port, timeout, ctx, addresses))
        conn.request("GET", "/", headers={"User-Agent": "kavacham/1.0"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        resp.read(2048)
        conn.close()
        return headers, None
    except Exception as exc:  # noqa: BLE001 - one network call, any failure is data
        return {}, str(exc)


def peer_chain(ss):
    """The certificates the server sent, leaf first, as DER.

    Empty on an interpreter that does not expose them (get_unverified_chain
    arrived in Python 3.13). An empty list means "this runtime cannot see the
    chain", which is reported as such rather than read as "there is no chain".
    The reason travels back with it so a runtime that half-supports this is
    diagnosable instead of silently leaf-only.
    """
    getter = getattr(ss, "get_unverified_chain", None)
    if getter is None:
        return [], "this interpreter has no get_unverified_chain"
    try:
        certs = getter() or []
    except Exception as exc:  # noqa: BLE001 - a runtime that will not answer is not a crash
        return [], f"get_unverified_chain raised {type(exc).__name__}: {exc}"
    if not certs:
        return [], "the runtime returned no chain"
    out, note = [], None
    for cert in certs:
        # some builds hand back DER bytes, others hand back certificate objects
        if isinstance(cert, (bytes, bytearray)):
            out.append(bytes(cert))
            continue
        try:
            encoding = getattr(getattr(ssl, "_ssl", ssl), "ENCODING_DER", 2)
            out.append(cert.public_bytes(encoding))
        except Exception as exc:  # noqa: BLE001
            note = f"public_bytes raised {type(exc).__name__}: {exc}"
            continue
    return out, note


def classify_verify(error):
    """Which rubric check a failed verification is, or None when the failure
    was not a verification verdict at all (a refused handshake, a timeout)."""
    text = (error or "").lower()
    if "certificate verify failed" not in text and "certificate_verify_failed" not in text:
        return None
    if "expired" in text or "not yet valid" in text:
        return "expired"
    if "hostname" in text or "doesn't match" in text or "does not match" in text:
        return "hostname"
    return "untrusted"


def hsts_findings(hsts, hsts2, both_reads_ok):
    """The HSTS verdict from the two reads.

    HSTS_INCONSISTENT needs two reads that both succeeded and disagreed. A read
    that errored is not a second opinion, and treating it as one invents a
    finding out of a dropped connection.
    """
    if both_reads_ok and hsts != hsts2:
        return [("HSTS_INCONSISTENT", f"first read {hsts or 'absent'!r}, second read {hsts2 or 'absent'!r}")]
    if not hsts:
        return [("NO_HSTS", "header absent")]
    age = 0
    for part in hsts.split(";"):
        part = part.strip().lower()
        if part.startswith("max-age="):
            try:
                age = int(part.split("=", 1)[1])
            except ValueError:
                age = 0
    if age < 15552000:
        return [("SHORT_HSTS", f"max-age={age}")]
    return []


SIG_ALGS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
}
KEY_ALGS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
}
OID_CN = "2.5.4.3"
OID_O = "2.5.4.10"
OID_SAN = "2.5.29.17"
WEAK_MARKERS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5")


def weak_cipher_name(name):
    """Is this negotiated suite name one the rubric calls weak?

    One function, used both to count what the probe can offer and to decide the
    finding, so a test of the naming is a test of the verdict. The families that
    a distro OpenSSL no longer builds still have to be classified here: a suite
    name is what the server negotiated, and an old server will still negotiate
    DES-CBC3-SHA even though no modern client offers it.
    """
    return any(marker in (name or "").upper() for marker in WEAK_MARKERS)


def _tlv(data, pos):
    tag = data[pos]
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or pos + n > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    end = pos + length
    if end > len(data):
        raise ValueError("truncated value")
    return tag, data[pos:end], end


def _children(data):
    out = []
    pos = 0
    while pos < len(data):
        tag, val, pos = _tlv(data, pos)
        out.append((tag, val))
    return out


def _oid(val):
    if not val:
        return ""
    first = val[0]
    parts = [first // 40, first % 40]
    n = 0
    for byte in val[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(n)
            n = 0
    return ".".join(str(p) for p in parts)


def _name_attrs(val):
    attrs = {}
    for _tag, rdn in _children(val):
        for _t, atv in _children(rdn):
            parts = _children(atv)
            if len(parts) >= 2:
                attrs[_oid(parts[0][1])] = parts[1][1].decode("utf-8", "replace")
    return attrs


def _time_to_epoch(tag, val):
    text = val.decode("ascii", "replace")
    if tag == 0x17:  # UTCTime, two-digit year
        year = int(text[0:2])
        year += 2000 if year < 50 else 1900
        text = str(year) + text[2:]
    elif tag != 0x18:  # GeneralizedTime
        raise ValueError("not a time")
    if text.endswith("Z"):
        text = text[:-1]
    year, month, day = int(text[0:4]), int(text[4:6]), int(text[6:8])
    hour, minute = int(text[8:10]), int(text[10:12])
    second = int(text[12:14]) if len(text) >= 14 else 0
    return calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))


def parse_certificate(der):
    """Read the certificate fields the rubric grades, straight from the DER.

    getpeercert() hands back an empty dict whenever verification is switched
    off, and verification is off exactly when the certificate is the thing
    under suspicion. So the bytes get read here instead.
    """
    facts = {
        "subject": "", "issuer": "", "not_before": None, "not_after": None,
        "days_left": None, "sans": [], "san_count": 0,
        "key_type": None, "key_bits": None, "sig_alg": None,
    }
    try:
        _tag, cert, _ = _tlv(der, 0)
        tbs = _children(cert)[0][1]
        items = _children(tbs)
        idx = 1 if items and items[0][0] == 0xA0 else 0
        sig_alg_id = _children(items[idx + 1][1])
        facts["sig_alg"] = SIG_ALGS.get(_oid(sig_alg_id[0][1]))
        issuer = _name_attrs(items[idx + 2][1])
        validity = _children(items[idx + 3][1])
        subject = _name_attrs(items[idx + 4][1])
        spki = _children(items[idx + 5][1])
        facts["issuer"] = issuer.get(OID_O) or issuer.get(OID_CN) or ""
        facts["subject"] = subject.get(OID_CN) or ""
        facts["not_before"] = _time_to_epoch(*validity[0])
        facts["not_after"] = _time_to_epoch(*validity[1])
        facts["days_left"] = int((facts["not_after"] - time.time()) // 86400)
        facts["not_before_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(facts["not_before"]))
        facts["not_after_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(facts["not_after"]))
        alg = _children(spki[0][1])
        facts["key_type"] = KEY_ALGS.get(_oid(alg[0][1]))
        bits = spki[1][1]
        inner = bits[1:] if bits[:1] == b"\x00" else bits
        if facts["key_type"] == "RSA":
            _t, key_seq, _ = _tlv(inner, 0)
            modulus = _children(key_seq)[0][1]
            facts["key_bits"] = int.from_bytes(modulus, "big").bit_length()
        elif facts["key_type"] == "EC" and len(inner) > 1:
            facts["key_bits"] = (len(inner) - 1) * 4  # uncompressed point: 04 || X || Y
        for tag, val in items[idx + 6:]:
            if tag == 0xA3:
                for _t, ext in _children(_children(val)[0][1]):
                    parts = _children(ext)
                    if _oid(parts[0][1]) == OID_SAN:
                        names = [v.decode("ascii", "replace") for t, v in _children(parts[-1][1]) if t == 0x82]
                        facts["sans"] = names[:10]
                        facts["san_count"] = len(names)
    except Exception:  # noqa: BLE001 - a certificate this cannot read is data, not a crash
        pass
    return facts


WEAK_FAMILIES = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5")


def weak_probe_detail():
    """What the weak-cipher probe can actually ask, and what it cannot.

    "Untested" is not good enough: the reader should see which families this
    interpreter can offer and which are simply not built into it.
    """
    ctx = ssl.create_default_context()
    spec = build_cipher_spec(WEAK_CIPHERS, 0)
    try:
        ctx.set_ciphers(spec)
    except ssl.SSLError:
        return {"offered": 0, "suites": [], "absent": list(WEAK_FAMILIES), "error": "cipher list rejected"}
    names = [c["name"] for c in ctx.get_ciphers()]
    offered = sorted({name for name in names if any(m in name.upper() for m in WEAK_FAMILIES)})
    absent = [f for f in WEAK_FAMILIES if not any(f in name.upper() for name in names)]
    return {"offered": len(offered), "suites": offered[:12], "absent": absent}


def weak_suites_offered():
    """How many weak suites this interpreter's OpenSSL can even offer.

    Ubuntu's OpenSSL 3 build ships without RC4 and 3DES, so a probe there can
    ask for them and get nothing. A check that could not be asked is reported
    as untested rather than as clean.
    """
    ctx = ssl.create_default_context()
    spec = build_cipher_spec(WEAK_CIPHERS, 0)
    try:
        ctx.set_ciphers(spec)
    except ssl.SSLError:
        return 0
    return sum(1 for c in ctx.get_ciphers() if weak_cipher_name(c["name"]))


def normalize_target(target):
    """Accept what people paste: a URL, a host, host:port, or an IPv6 literal."""
    text = (target or "").strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    text = text.split("@")[-1].rstrip(".")
    port = 443
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
    elif text.count(":") == 1:
        host, _, maybe_port = text.partition(":")
        if maybe_port.isdigit():
            port = int(maybe_port)
        else:
            host = text
    else:
        host = text
    host = host.lower()
    # a pasted internationalised name is a hostname, not a typo: DNS takes the
    # punycode form, so encode it here rather than letting a validator refuse it
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass  # left as typed; the caller's validation refuses it with a reason
    return host, port


def audit(host, port=443, timeout=8, addresses=None):
    findings = []
    result = {
        "host": host,
        "port": port,
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    # the three handshakes are independent, so a host that blackholes the port
    # costs one timeout, not three
    with ThreadPoolExecutor(max_workers=4) as pool:
        # three attempts at the handshake a normal client makes: one attempt is not evidence,
        # and a transient failure silently fell through to the weak-cipher probe, which changed
        # the cipher, the chain and therefore the grade - F, C and D from four simultaneous runs
        # of the same host.
        first_fs = [pool.submit(tls_connect, host, port, timeout, None, None, None, None, False, addresses)
                    for _ in range(3)]
        weak_f = pool.submit(tls_connect, host, port, timeout,
                             ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2, WEAK_CIPHERS, 0, False, addresses)
        # three attempts: one is not evidence (see aggregate_legacy)
        legacy_fs = [pool.submit(tls_connect, host, port, timeout,
                                 ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1, "ALL", 0, False, addresses)
                     for _ in range(3)]
        static_f = pool.submit(tls_connect, host, port, timeout,
                               ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2,
                               "AES128-SHA:AES256-SHA", 0, False, addresses)
        # 1. the handshake a normal client makes, with the trust store switched on
        first_attempts = [f.result() for f in first_fs]
        ok, info, error = next(((o, i, e) for o, i, e in first_attempts if o), first_attempts[0])
        if not ok:
            # The three attempts above run while the weak and legacy probes are also open, so a
            # busy machine can time all three out at the default budget. One patient attempt is
            # still the handshake a normal client makes, with the trust store on, and it is the
            # only way to turn "could not verify the chain" into a verdict.
            ok, info, error = tls_connect(host, port, timeout * 3, None, None, None, None, False, addresses)
            first_attempts.append((ok, info, error))
        result["primary_attempts"] = [("ok" if o else error_kind(e)) for o, i, e in first_attempts]
        weak_ok, weak_info, weak_err = weak_f.result()
        legacy_attempts = [f.result() for f in legacy_fs]
        legacy_ok, legacy_info, legacy_err = legacy_attempts[0]
        static_ok, static_info, static_err = static_f.result()
    verify_class = None
    primary_ok = ok
    if ok:
        result["chain_valid"] = True
    else:
        verify_class = classify_verify(error)
        if verify_class:
            # the certificate is the evidence: read it without the trust store
            # rather than calling a badly-signed host unreachable
            result["chain_valid"] = False
            result["verify_error"] = error
            result["verify_class"] = verify_class
            ok2, info2, _ = tls_connect(host, port, timeout, insecure=True, addresses=addresses)
            if ok2:
                ok, info = True, info2

    # 2. a weak cipher only counts if the server actually negotiated one: the
    # weak probe offers the weak list and nothing else
    weak_cipher = (weak_info.get("cipher") or "")
    weak_accepted = bool(weak_ok) and weak_cipher_name(weak_cipher)
    # TLS 1.0 and 1.1 are probed as a ceiling, not as a minimum
    legacy_version = (legacy_info.get("version") or "")

    # 3. a host that only speaks a weak or legacy configuration is not
    # unreachable; it is the worst case, and it has to be graded as such
    if not ok and weak_ok:
        ok, info = True, weak_info
        result["reached_only_by_weak_probe"] = True
    elif not ok and legacy_ok and (legacy_info.get("version") in ("TLSv1", "TLSv1.1")):
        ok, info = True, legacy_info
        result["reached_only_by_legacy_probe"] = True
    elif not ok and static_ok:
        ok, info = True, static_info
        result["reached_only_by_static_rsa_probe"] = True

    # A fallback probe runs without the trust store, so it cannot have verified the chain.
    # Reporting True there was the second face of the load-dependent grade: a transient primary
    # failure fell through to the weak probe and the host came back with a valid chain it never
    # checked, losing CHAIN_INVALID and grading better under load.
    # Any answer that is not the trusted handshake leaves the chain unverified - not only one
    # that would otherwise have claimed True. A run whose primary timed out carries no
    # chain_valid at all, and grading that is the same mistake in its quieter form: the host
    # came back C for a chain nobody had checked.
    # ... but a verify error is the opposite of an absence: the trust store was consulted and it
    # said no. That is a checked chain, and it is invalid. Only a primary that failed without a
    # verdict leaves the chain unknown.
    chain_unverified = bool(ok and chain_is_unverified(primary_ok, verify_class, error))
    if chain_unverified:
        result["chain_valid"] = None
        result["chain_note"] = (result.get("chain_note") or "") + \
            "the handshake that answered was a fallback probe without the trust store, so the chain was not verified"

    result["reachable"] = ok
    result["error"] = error if not ok else None
    if not ok:
        # A grade is a statement about a configuration this tool saw. When no
        # handshake completed there is no configuration to grade, and printing F
        # 0/100 said "this host is bad at TLS" about a host that may not exist.
        # The honest result is that nothing was measured, with the reason.
        cause = error or weak_err or legacy_err or "no reason given"
        kind = "unreachable" if error_kind(cause) == "unreachable" else "no_handshake"
        set_not_graded(result, kind, "no TLS handshake completed: " + cause)
        result["findings"] = []
        return result

    result["version"] = info["version"]
    result["cipher"] = info["cipher"]
    result["bits"] = info["bits"]
    facts = parse_certificate(info.get("der") or b"")
    result["cert"] = facts
    result["key"] = {"key_type": facts["key_type"], "key_bits": facts["key_bits"], "sig_alg": facts["sig_alg"]}
    result["chain_links"] = max(0, len(info.get("chain") or []) - 1)
    result["chain_visible"] = bool(info.get("chain"))
    result["chain_note"] = info.get("chain_note")
    probe = weak_probe_detail()
    result["weak_suites_offered"] = probe["offered"]
    result["weak_cipher_tested"] = probe["offered"] > 0
    result["weak_probe"] = probe

    result["weak_cipher_accepted"] = weak_accepted
    result["weak_cipher"] = weak_cipher if weak_accepted else None
    result["weak_cipher_probe"] = weak_err if not weak_ok else weak_cipher
    legacy_state = aggregate_legacy(legacy_attempts)
    result["legacy_attempts"] = [legacy_state_of(o, i, e) for o, i, e in legacy_attempts]
    result["tls10_11_state"] = legacy_state
    result["tls10_11_accepted"] = True if legacy_state == "accepted" else (False if legacy_state == "refused" else None)
    result["legacy_version"] = legacy_version if legacy_state == "accepted" else None
    result["legacy_probe"] = legacy_err if not legacy_ok else legacy_version
    result["static_rsa_probe"] = static_err if not static_ok else static_info.get("cipher")

    # Two reads, because a load-balanced host can answer with different headers
    # on consecutive connections. paypal.com did exactly that on 2026-12-27,
    # which is why this check exists. They run at the same time but on separate
    # connections, so neither read sees the other's socket.
    with ThreadPoolExecutor(max_workers=2) as pool:
        h1 = pool.submit(fetch_headers, host, port, timeout, True, addresses)
        h2 = pool.submit(fetch_headers, host, port, timeout, True, addresses)
        headers, header_error = h1.result()
        headers2, header_error2 = h2.result()
    both_reads_ok = header_error is None and header_error2 is None
    result["headers"] = {k: headers.get(k, "") for k in STANDARD_HEADERS}
    result["header_error"] = header_error
    result["header_error2"] = header_error2
    result["hsts_reads"] = 2 if both_reads_ok else 1

    def add(check, detail):
        spec = RUBRIC[check]
        findings.append({"check": check, "title": spec["title"], "points": spec["points"], "why": spec["why"], "detail": detail})

    if result["tls10_11_accepted"]:
        add("TLS_BELOW_12", f"accepted {result['legacy_version']}")
    elif result["tls10_11_accepted"] is None:
        # Not a rubric check: it scores nothing. It exists so the report can say the tool does
        # not know, and so the host is not graded clean on a probe that never answered.
        findings.append({
            "check": "TLS_BELOW_12_UNKNOWN",
            "title": "Could not determine whether TLS 1.0/1.1 is accepted",
            "points": 0,
            "why": ("A probe that gets no answer is not evidence the protocol is refused. Grading the "
                    "host clean on it would be a guess, and the guess would be in the host's favour."),
            "detail": f"the legacy probe got no answer ({result['legacy_probe']})",
        })
    refused_detail = refuses_modern(primary_ok, verify_class, error, legacy_state,
                                    result.get("legacy_version"), weak_ok, (weak_info.get("version") or ""))
    if refused_detail:
        add("REFUSES_TLS12", refused_detail)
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
    if result.get("chain_valid") is False and verify_class in ("untrusted", "hostname"):
        add("CHAIN_INVALID", "the default trust store rejected the chain: " + str(result.get("verify_error", "")).split(":", 1)[-1].strip())
    bits = facts.get("key_bits")
    key_type = facts.get("key_type")
    if bits is not None and ((key_type == "RSA" and bits < 2048) or (key_type == "EC" and bits < 224)):
        add("WEAK_KEY", f"{bits}-bit {key_type}")
    if "sha1" in (facts.get("sig_alg") or "").lower():
        add("SHA1_SIGNATURE", f"leaf {facts['sig_alg']}")
    else:
        # a SHA-1 intermediate is the same weakness one link up, and it is only
        # visible when the runtime hands over the chain the server actually sent
        for position, cert_der in enumerate((info.get("chain") or [])[1:], start=1):
            link = parse_certificate(cert_der)
            if "sha1" in (link.get("sig_alg") or "").lower():
                add("SHA1_SIGNATURE", f"chain link {position} ({link.get('subject') or 'unnamed'}) {link['sig_alg']}")
                break
    hsts = headers.get("strict-transport-security", "")
    hsts2 = headers2.get("strict-transport-security", "")
    for check, detail in hsts_findings(hsts, hsts2, both_reads_ok):
        add(check, detail)

    score = score_from(findings)
    result["score"] = score
    result["grade"] = grade_for(score)
    result["graded"] = True
    result["findings"] = findings
    # Not graded rather than graded well: the tool does not know whether this host speaks TLS
    # 1.0/1.1, and "A" is the one answer that would tell a reader they are fine.
    if apply_undetermined(result, findings):
        return result
    if chain_unverified:
        # Same rule, different fact: the chain was never verified because a fallback handshake
        # answered. Grading anyway would let a host improve under load by losing CHAIN_INVALID.
        set_not_graded(result, "chain_unverified",
                       "the handshake that answered ran without the trust store, so the certificate "
                       "chain was not verified and the host cannot be graded")
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def render_text(results, stream=sys.stdout):
    for r in results:
        if r.get("graded"):
            stream.write(f"\n{r['host']}:{r['port']}  grade {r['grade']}  score {r['score']}/100\n")
        else:
            stream.write(f"\n{r['host']}:{r['port']}  not graded\n")
            stream.write(f"  {r.get('not_graded') or 'nothing was measured'}\n")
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


def write_misp(results, out_path, source_name, source_generated=None):
    """Export a run to MISP, read it back, and return the summary.

    One function so the CLI and measure.py cannot produce two different exports
    of the same run: the summary names the measurement it was built from, and a
    reader can check the two files are the same run rather than two neighbours.
    """
    event = to_misp(results)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(event, fh, indent=2)
        fh.write("\n")
    back = json.load(open(out_path, encoding="utf-8"))
    checks = verify_misp(back)
    passed = sum(1 for _, ok in checks if ok)
    attrs = back["Event"]["Attribute"]
    return {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source": os.path.basename(source_name),
        "source_measurement": source_generated,
        "event_info": back["Event"]["info"],
        "attributes": len(attrs),
        "attributes_by_type": {t: sum(1 for a in attrs if a["type"] == t) for t in sorted({a["type"] for a in attrs})},
        "hosts_with_findings": sorted({a["value"] for a in attrs if a["type"] == "hostname"}),
        "checks": [{"check": name, "ok": ok} for name, ok in checks],
        "checks_passed": passed,
        "checks_total": len(checks),
    }


def cmd_misp(args):
    with open(args.source, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    results = doc.get("results", doc if isinstance(doc, list) else [])
    summary = write_misp(results, args.out, args.source, doc.get("generated"))
    if args.summary:
        with open(args.summary, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
            fh.write("\n")
    for check in summary["checks"]:
        print(("ok   " if check["ok"] else "FAIL ") + check["check"])
    print(f"{summary['checks_passed']}/{summary['checks_total']} checks, "
          f"{summary['attributes']} attributes, {len(summary['hosts_with_findings'])} hosts")
    return 0 if summary["checks_passed"] == summary["checks_total"] else 1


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
    (["REFUSES_TLS12"], 0, "F"),
    (["REFUSES_TLS12", "TLS_BELOW_12", "NO_HSTS"], 0, "F"),
]


# A public certificate that expired in 2015 (expired.badssl.com, read
# 2026-12-28). Fixtured so the parser that has to work when the trust store is
# off is tested offline, without a network.
EXPIRED_CERT_DER_B64 = (
    "MIIFSzCCBDOgAwIBAgIQSueVSfqavj8QDxekeOFpCTANBgkqhkiG9w0BAQsFADCBkDELMAkGA1UE"
    "BhMCR0IxGzAZBgNVBAgTEkdyZWF0ZXIgTWFuY2hlc3RlcjEQMA4GA1UEBxMHU2FsZm9yZDEaMBgG"
    "A1UEChMRQ09NT0RPIENBIExpbWl0ZWQxNjA0BgNVBAMTLUNPTU9ETyBSU0EgRG9tYWluIFZhbGlk"
    "YXRpb24gU2VjdXJlIFNlcnZlciBDQTAeFw0xNTA0MDkwMDAwMDBaFw0xNTA0MTIyMzU5NTlaMFkx"
    "ITAfBgNVBAsTGERvbWFpbiBDb250cm9sIFZhbGlkYXRlZDEdMBsGA1UECxMUUG9zaXRpdmVTU0wg"
    "V2lsZGNhcmQxFTATBgNVBAMUDCouYmFkc3NsLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC"
    "AQoCggEBAMIE7PiM7gTCs9hQ1XBYzJMY61yoaEmwIrX5lZ6xKyx2PmzAS2BMTOqytMAPgLaw+XLJ"
    "hgL5XEFdEyt/ccRLvOmULlA3pmccYYz2QULFRtMWhyefdOsKnRFSJiFzbIRMeVXk0WvoBj1IFVKt"
    "syjbqv9u/2CVSndrOfEk0TG23U3AxPxTuW1CrbV8/q71FdIzSOciccfCFHpsKOo3St/qbLVytH5a"
    "ohbcabFXRNsKEqveww9HdFxBIuGa+RuT5q0iBikusbpJHAwnnqP7i/dAcgCskgjZjFeEU4EFy+b+"
    "a1SYQCeFxxC7c3DvaRhBB0VVfPlkPz0sw6l865MaTIbRyoUCAwEAAaOCAdUwggHRMB8GA1UdIwQY"
    "MBaAFJCvajqUWgvYkOoSVnPfQ7Q6KNrnMB0GA1UdDgQWBBSd7sF7gQs6R2lxGH0RN5O8pRs/+zAO"
    "BgNVHQ8BAf8EBAMCBaAwDAYDVR0TAQH/BAIwADAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUH"
    "AwIwTwYDVR0gBEgwRjA6BgsrBgEEAbIxAQICBzArMCkGCCsGAQUFBwIBFh1odHRwczovL3NlY3Vy"
    "ZS5jb21vZG8uY29tL0NQUzAIBgZngQwBAgEwVAYDVR0fBE0wSzBJoEegRYZDaHR0cDovL2NybC5j"
    "b21vZG9jYS5jb20vQ09NT0RPUlNBRG9tYWluVmFsaWRhdGlvblNlY3VyZVNlcnZlckNBLmNybDCB"
    "hQYIKwYBBQUHAQEEeTB3ME8GCCsGAQUFBzAChkNodHRwOi8vY3J0LmNvbW9kb2NhLmNvbS9DT01P"
    "RE9SU0FEb21haW5WYWxpZGF0aW9uU2VjdXJlU2VydmVyQ0EuY3J0MCQGCCsGAQUFBzABhhhodHRw"
    "Oi8vb2NzcC5jb21vZG9jYS5jb20wIwYDVR0RBBwwGoIMKi5iYWRzc2wuY29tggpiYWRzc2wuY29t"
    "MA0GCSqGSIb3DQEBCwUAA4IBAQBqevHa/wMHcnjFZqFPRkMOXxQhjHUa6zbgH6QQFezaMyV8O7UK"
    "xwE4PSf9WNnM6i1pOXy+l+8L1gtY54x/v7NMHfO3kICmNnwUW+wHLQI+G1tjWxWrAPofOxkt3+Ij"
    "EBEHfnJ/4r+3ABuYLyw/zoWaJ4wQIghBK4o+gk783SHGVnRwpDTysUCeK1iiWQ8dSO/rET7BSp68"
    "ZVVtxqPv1dSWzfGuJ/ekVxQ8lEEFeouhN0fX9X3c+s5vMaKwjOrMEpsi8TRwz311SotoKQwe6Zao"
    "z7ASH1wq7mcvf71z81oBIgxw+s1F73hczg36TuHvzmWfRwxPuzZEaFZcVlmtqoq8"
)


def cmd_selftest(args):
    """Grade synthetic finding sets and check the offline logic, so CI needs
    no network. A red build means the arithmetic or the parsers broke."""
    failures = 0
    total = 0

    def check(name, got, want):
        nonlocal failures, total
        total += 1
        ok = got == want
        if not ok:
            failures += 1
        print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" (got {got!r}, wanted {want!r})"))

    for checks, want_score, want_grade in SELFTEST_CASES:
        findings = [{"check": c, "points": RUBRIC[c]["points"]} for c in checks]
        score = score_from(findings)
        grade = grade_for(score)
        check(f"grade {'+'.join(checks) or 'no findings'} -> {score} {grade}", (score, grade), (want_score, want_grade))

    # the legacy probe's three states, and the decision that follows from the third
    check("legacy: any successful attempt means legacy TLS is accepted",
          aggregate_legacy([(False, {}, "tls error: alert"), (True, {"version": "TLSv1"}, None),
                            (False, {}, "connection error: timed out")]), "accepted")
    check("legacy: all refusals with no answer anywhere is a refusal",
          aggregate_legacy([(False, {}, "tls error: alert"), (False, {}, "tls error: alert")]), "refused")
    check("legacy: one unanswered attempt is enough to make it undetermined",
          aggregate_legacy([(False, {}, "tls error: alert"), (False, {}, "connection error: timed out")]), "no_answer")
    check("legacy: a timeout is no answer, not a refusal",
          legacy_state_of(False, {}, "connection error: timed out"), "no_answer")
    check("legacy: a TLS error is a refusal",
          legacy_state_of(False, {}, "tls error: WRONG_VERSION_NUMBER"), "refused")
    check("legacy: a completed legacy handshake is acceptance",
          legacy_state_of(True, {"version": "TLSv1"}, None), "accepted")
    synthetic = {"host": "synthetic", "graded": True, "score": 100, "grade": "A+"}
    decided = apply_undetermined(synthetic, [{"check": "TLS_BELOW_12_UNKNOWN", "points": 0}])
    check("a probe that got no answer leaves the host ungraded",
          (decided, synthetic.get("graded"), synthetic.get("grade"), synthetic.get("not_graded_kind")),
          (True, False, None, "probe_no_answer"))
    check("a graded result is left alone when nothing is undetermined",
          apply_undetermined({"graded": True}, [{"check": "TLS_BELOW_12", "points": 30}]), False)
    try:
        set_not_graded({}, "made_up_kind", "x")
        unmapped = "no error"
    except ValueError:
        unmapped = "refused"
    check("an unmapped not-graded kind is refused rather than emitted", unmapped, "refused")

    # the rubric change: refusing TLS 1.2 and above is F, with the versions it accepts named
    check("refusal: a host that only answers at TLS 1.0 is F, and the finding says so",
          refuses_modern(False, None, "tls error: SSLV3_ALERT_HANDSHAKE_FAILURE", "accepted", "TLSv1", False, ""),
          "refused TLS 1.2 and above; the handshake completed only at TLSv1")
    check("refusal: a host that only answers at TLS 1.1 is F, and the finding says so",
          refuses_modern(False, None, "tls error: alert protocol version", "accepted", "TLSv1.1", False, ""),
          "refused TLS 1.2 and above; the handshake completed only at TLSv1.1")
    check("refusal: a timeout is not a refusal",
          refuses_modern(False, None, "connection error: timed out", "no_answer", None, False, ""), None)
    check("refusal: a host that answers TLS 1.2 has not refused it",
          refuses_modern(True, None, None, "accepted", "TLSv1", False, ""), None)
    check("refusal: a verify verdict is not a protocol refusal",
          refuses_modern(False, "untrusted", "certificate verify failed: self-signed certificate",
                         "accepted", "TLSv1", False, ""), None)
    check("refusal: a weak-probe success at TLS 1.2 contradicts the refusal",
          refuses_modern(False, None, "tls error: alert", "refused", None, True, "TLSv1.2"), None)
    check("refusal: a weak-probe success at TLS 1.0 is the same fact as a legacy success",
          refuses_modern(False, None, "tls error: alert", "refused", None, True, "TLSv1"),
          "refused TLS 1.2 and above; the handshake completed only at TLSv1")

    # a refused handshake can never produce an ungraded result: it is a verdict, not an absence
    refusing = {"host": "synthetic-refuser", "graded": True, "score": 0, "grade": "F"}
    refused_findings = [{"check": "REFUSES_TLS12", "points": RUBRIC["REFUSES_TLS12"]["points"]},
                        {"check": "TLS_BELOW_12", "points": RUBRIC["TLS_BELOW_12"]["points"]}]
    undetermined = apply_undetermined(refusing, refused_findings)
    check("a refused handshake is graded F, never ungraded",
          (undetermined, refusing.get("graded"), refusing.get("grade"), refusing.get("not_graded_kind")),
          (False, True, "F", None))

    # and only no_answer can leave the chain unverified
    check("chain: a refused primary is a verdict, not an unverified chain",
          chain_is_unverified(False, None, "tls error: SSLV3_ALERT_HANDSHAKE_FAILURE"), False)
    check("chain: a primary that got no answer leaves the chain unverified",
          chain_is_unverified(False, None, "connection error: timed out"), True)
    check("chain: a verify verdict is a checked chain",
          chain_is_unverified(False, "untrusted", "certificate verify failed: self-signed certificate"), False)
    check("chain: a successful primary is a verified chain",
          chain_is_unverified(True, None, None), False)

    check("grade bands are ordered highest first",
          [letter for _, letter in GRADE_BANDS], ["A+", "A", "B", "C", "D", "F"])

    # a verification failure is a rubric check, not an unreachable host
    check("verify: expired certificate", classify_verify("certificate verify failed: certificate has expired"), "expired")
    check("verify: self-signed", classify_verify("certificate verify failed: self-signed certificate"), "untrusted")
    check("verify: refused handshake is not a chain verdict",
          classify_verify("tls error: SSLV3_ALERT_HANDSHAKE_FAILURE"), None)

    # the HSTS verdict needs two reads that both worked
    check("hsts: absent", [c for c, _ in hsts_findings("", "", True)], ["NO_HSTS"])
    check("hsts: two reads disagree", [c for c, _ in hsts_findings("", "max-age=31536000", True)], ["HSTS_INCONSISTENT"])
    check("hsts: a failed second read is not a disagreement",
          [c for c, _ in hsts_findings("", "max-age=31536000", False)], ["NO_HSTS"])
    check("hsts: short max-age", [c for c, _ in hsts_findings("max-age=100", "max-age=100", True)], ["SHORT_HSTS"])
    check("hsts: a good header", hsts_findings("max-age=31536000", "max-age=31536000", True), [])

    # what people paste: a URL, a bare host, a port, a trailing dot, an IDN
    check("target: a pasted URL", normalize_target("https://github.com/x/y"), ("github.com", 443))
    check("target: host:port", normalize_target("example.org:8443"), ("example.org", 8443))
    check("target: trailing dot", normalize_target("GitHub.com."), ("github.com", 443))
    check("target: an IPv6 literal with a port", normalize_target("[2606:4700::1]:8443"), ("2606:4700::1", 8443))
    check("target: a userinfo prefix", normalize_target("user@github.com"), ("github.com", 443))
    check("target: an internationalised name becomes punycode",
          normalize_target("MÜNCHEN.DE"), ("xn--mnchen-3ya.de", 443))

    # the weak-cipher verdict is a naming decision, and the families a distro
    # OpenSSL no longer builds still have to be named: this is the half of the
    # check that no local server can prove here
    check("weak cipher: 3DES is named weak", weak_cipher_name("ECDHE-RSA-DES-CBC3-SHA"), True)
    check("weak cipher: RC4 is named weak", weak_cipher_name("ECDHE-RSA-RC4-SHA"), True)
    check("weak cipher: single DES is named weak", weak_cipher_name("DES-CBC-SHA"), True)
    check("weak cipher: EXPORT is named weak", weak_cipher_name("EXP-RC4-MD5"), True)
    check("weak cipher: MD5 is named weak", weak_cipher_name("AES128-MD5"), True)
    check("weak cipher: an AEAD suite is not", weak_cipher_name("TLS_AES_256_GCM_SHA384"), False)
    check("weak cipher: an empty name is not a weak suite", weak_cipher_name(""), False)

    # a name is resolved once by the caller and the probe must use that answer:
    # an unresolvable name with a pinned address must fail on the address, not
    # on DNS, or the pin is decorative
    def socket_error(**kwargs):
        try:
            open_socket("name-that-does-not-resolve.invalid", 9, 2, **kwargs).close()
            return "connected"
        except socket.gaierror:
            return "dns"
        except OSError:
            return "address"

    check("pinned address: the probe connects to it, not to the name",
          socket_error(addresses=["127.0.0.1"]), "address")
    check("no pinned address: the name is resolved as usual",
          socket_error(), "dns")

    # a pinned list falls through to the next address, and reports the first
    # address's failure when they all fail
    import threading
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    accepted = []

    def accept_one():
        try:
            conn, _ = listener.accept()
            accepted.append(True)
            conn.close()
        except OSError:
            pass

    thread = threading.Thread(target=accept_one, daemon=True)
    thread.start()
    connected = False
    try:
        sock = open_socket("pinned.example", port, 2, ["127.0.0.2", "127.0.0.1"])
        connected = True
        sock.close()
    except OSError as exc:
        connected = str(exc)
    finally:
        thread.join(timeout=2)  # the accept happens on the other thread; wait for it
        listener.close()
    check("a pinned list falls through to the address that answers",
          (connected is True and bool(accepted)) or f"connected={connected} accepted={accepted}", True)

    # the count is printed on the page and in the README, so adding a check has
    # to be a deliberate act in three places, not a silent drift
    check("rubric size matches the published count", len(RUBRIC), 12)

    # a target is whatever was pasted into the shell
    check("target: a pasted URL", normalize_target("https://example.org/path?x=1"), ("example.org", 443))
    check("target: host and port", normalize_target("example.org:8443"), ("example.org", 8443))
    check("target: capitals and a trailing dot", normalize_target("EXAMPLE.ORG."), ("example.org", 443))
    check("target: an IPv6 literal with a port", normalize_target("[2001:db8::1]:8443"), ("2001:db8::1", 8443))
    check("target: nothing", normalize_target(""), ("", 443))

    # the cipher string has to keep the weak list and the security level in one
    check("cipher spec keeps the weak list", build_cipher_spec("RC4:3DES", 0), "RC4:3DES:@SECLEVEL=0")
    check("cipher spec does not double the security level", build_cipher_spec("ALL:@SECLEVEL=0", 0), "ALL:@SECLEVEL=0")
    check("cipher spec without a level", build_cipher_spec("HIGH", None), "HIGH")

    # the certificate parser, on bytes whose validity window has already closed
    cert = parse_certificate(base64.b64decode("".join(EXPIRED_CERT_DER_B64)))
    check("cert: subject", cert["subject"], "*.badssl.com")
    check("cert: issuer", cert["issuer"], "COMODO CA Limited")
    check("cert: expiry is in the past", cert["days_left"] < 0, True)
    check("cert: signature algorithm", cert["sig_alg"], "sha256WithRSAEncryption")
    check("cert: key type", cert["key_type"], "RSA")
    check("cert: key size", cert["key_bits"] >= 2048, True)

    print(f"{total - failures}/{total} cases pass")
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
    r.add_argument("--json", action="store_true", help="print the rubric as JSON, for the page and its guards")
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
        host, port = normalize_target(target)
        if not host:
            sys.stderr.write(f"kavacham: cannot read a host out of {target!r}\n")
            return 2
        results.append(audit(host, port, args.timeout))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump({"tool": f"kavacham {VERSION}", "results": results}, fh, indent=2)
            fh.write("\n")
    if args.csv:
        with open(args.csv, "w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["host", "port", "grade", "score", "version", "cipher", "days_left", "findings", "not_graded"])
            for r in results:
                writer.writerow([r["host"], r["port"], r.get("grade") or "", r.get("score") if r.get("score") is not None else "",
                                 r.get("version", ""), r.get("cipher", ""),
                                 (r.get("cert") or {}).get("days_left", ""), ";".join(f["check"] for f in r["findings"]),
                                 r.get("not_graded", "")])
    if args.json:
        json.dump({"tool": f"kavacham {VERSION}", "results": results}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        render_text(results)
    if args.fail_on:
        order = ["F", "D", "C", "B", "A", "A+"]
        floor = order.index(args.fail_on)
        # a host nothing could be measured on is below every floor: a script
        # asking "fail if worse than B" must not pass because the host was down
        if any(not r.get("graded") or order.index(r["grade"]) < floor for r in results):
            return 1
    # 2 means nothing was measured at all, which is different from a graded host
    if results and not any(r.get("graded") for r in results):
        return 2
    return 0


def cmd_rubric(args):
    rubric = {k: {"points": v["points"], "title": v["title"], "why": v["why"]} for k, v in RUBRIC.items()}
    if getattr(args, "json", False):
        # The page reads this, not a measurement run: the rubric is a property of the engine, so
        # adding a check to RUBRIC must show on the page without waiting for a live measurement.
        print(json.dumps({"rubric": rubric,
                          "bands": [{"letter": letter, "floor": floor} for floor, letter in GRADE_BANDS],
                          "checks": len(RUBRIC)}, indent=2, sort_keys=True))
        return 0
    print(json.dumps(rubric, indent=2))
    print("\nbands: " + ", ".join(f"{letter}>={floor}" for floor, letter in GRADE_BANDS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
