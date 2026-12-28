#!/usr/bin/env python3
"""chaincheck.py - prove the chain read in both directions, on a runtime that has it.

The chain read was landed against the deployed service, which is not a
regression test: nothing in CI would have noticed if it stopped working. This
does, on an interpreter that exposes SSLSocket.get_unverified_chain().

    python3 chaincheck.py

Exit codes: 0 the chain read works both ways, 1 it does not, 2 it could not be
checked here (no chain support in this interpreter, or no network) - a skip that
says why, never a skip that looks like a pass.
"""

from __future__ import annotations

import os
import ssl
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kavacham  # noqa: E402

SKIP = 2


def main() -> int:
    if not hasattr(ssl.SSLSocket, "get_unverified_chain"):
        print(f"skip: this interpreter ({sys.version.split()[0]}) has no "
              f"SSLSocket.get_unverified_chain; the chain read needs 3.13 or newer")
        return SKIP

    ok, _info, err = kavacham.tls_connect("github.com", 443, 8)
    if not ok:
        print(f"skip: this runner cannot reach the internet ({err})")
        return SKIP

    failures = 0

    def check(name, condition, detail=""):
        nonlocal failures
        if condition:
            print("ok   " + name + (f" ({detail})" if detail else ""))
        else:
            failures += 1
            print("FAIL " + name + (f" ({detail})" if detail else ""))

    # 1. a SHA-1 intermediate has to be named, one link up
    sha1_host = "sha1-intermediate.badssl.com"
    result = kavacham.audit(sha1_host, 443, 10)
    if not result.get("reachable"):
        print(f"skip: {sha1_host} did not answer ({result.get('error')}); badssl may be down")
        return SKIP
    fired = {f["check"]: f for f in result.get("findings", [])}
    check(f"{sha1_host}: the chain is visible", result.get("chain_visible") is True,
          f"links={result.get('chain_links')}")
    check(f"{sha1_host}: SHA1_SIGNATURE fires", "SHA1_SIGNATURE" in fired,
          fired.get("SHA1_SIGNATURE", {}).get("detail", "did not fire"))
    check(f"{sha1_host}: the finding names a chain link",
          str(fired.get("SHA1_SIGNATURE", {}).get("detail", "")).startswith("chain link"))

    # 2. a clean chain has to stay quiet, and still be read
    clean = kavacham.audit("github.com", 443, 10)
    clean_fired = {f["check"] for f in clean.get("findings", [])}
    check("github.com: the chain is visible", clean.get("chain_visible") is True,
          f"links={clean.get('chain_links')}")
    check("github.com: no SHA1_SIGNATURE", "SHA1_SIGNATURE" not in clean_fired)

    print(f"{6 - failures}/6 chain checks pass")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    code = main()
    if code == SKIP:
        # A skip that exits 0 is indistinguishable from a pass in the run list.
        # So a skip is red by default, with the reason above it, and only the
        # workflow that means to allow it sets CHAINCHECK_ALLOW_SKIP=1.
        if os.environ.get("CHAINCHECK_ALLOW_SKIP") == "1":
            print("skip allowed: CHAINCHECK_ALLOW_SKIP=1")
            sys.exit(0)
        print("FAIL: the chain read was not checked here. Set CHAINCHECK_ALLOW_SKIP=1 to allow this skip.")
        sys.exit(1)
    sys.exit(code)
