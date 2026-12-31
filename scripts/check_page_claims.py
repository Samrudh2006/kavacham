#!/usr/bin/env python3
"""Every claim a commit made about the page is still in the page.

An edit script that matches a string and replaces it with an identical one, or fails on
whitespace and commits anyway, leaves a commit message that says the change is in when it is
not. So this checks the artifact, not the script's exit code and not the commit: each thing a
message said was added has to be findable in index.html.

Add a row here when you land something a message claims.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")

# (what the message claimed, a pattern that proves it is there)
CLAIMS = [
    ("the header section draws every read", r'id="hsts-chart"'),
    ("the build stamp is named in the footer", r'id="build-sha"'),
    ("the footer says build.json points one commit back", r"points one commit back"),
    ("testssl.sh is linked", r'<a href="https://testssl\.sh/"'),
    ("Mozilla Observatory is linked", r'<a href="https://observatory\.mozilla\.org/"'),
    ("SSL Labs is linked", r'<a href="https://www\.ssllabs\.com/ssltest/"'),
    ("Sigma is linked", r'<a href="https://github\.com/SigmaHQ/sigma"'),
    ("MISP is linked", r'<a href="https://www\.misp-project\.org/"'),
    ("the limits section is on the page", r'id="limits"'),
    ("the four findings tables exist", r'id="hosts-table"[\s\S]*id="rubric-table"[\s\S]*id="history-table"[\s\S]*id="misp-table"'),
]


def main() -> int:
    if not os.path.exists(PAGE):
        print("page claims: index.html is missing", file=sys.stderr)
        return 1
    page = open(PAGE, encoding="utf-8").read()
    missing = [(what, pat) for what, pat in CLAIMS if not re.search(pat, page)]
    if missing:
        for what, pat in missing:
            print("page claims: %s - not found (%s)" % (what, pat), file=sys.stderr)
        return 1
    print("page claims: %d of %d claims found in index.html" % (len(CLAIMS), len(CLAIMS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
