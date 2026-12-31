#!/usr/bin/env python3
"""Every number in the page's prose is either a stated constant or derived from a file.

A number typed into the HTML is the one kind of figure nothing regenerates: the page stays
internally consistent and drifts from the run behind it. This lists the numeric literals in the
page's visible text (code blocks excluded, because they are commands and their output) and
requires each to appear below with a reason. A new number fails until someone says what it is.

The pass line prints how many it examined, so a count that falls is visible.
"""
import html
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")

# literal: why it may be typed rather than read from a file
CONSTANTS = {
    "443": "the only port this audits",
    "8443": "an example of a port the page does not audit",
    "3.9": "the oldest Python the tool supports",
    "100": "the score a host starts from and the scale the grade is out of",
    "20": "what the captured card shows: F 20/100 (see docs/screenshots.json)",
    "1.0": "a TLS version named in prose",
    "1.1": "a TLS version named in prose",
    "1.2": "a TLS version named in prose",
    "1.3": "a TLS version named in prose",
    "2026": "the year in a dated provenance line",
    "12": "midnight in a dated provenance line",
    "3": "a count of things named in the same sentence",
    "2": "a count of things named in the same sentence",
    "1": "a count of things named in the same sentence",
    "10": "a deduction named in the same sentence",
    "01": "a section number",
    "02": "a section number",
    "03": "a section number",
    "04": "a section number",
    "05": "a section number",
    "06": "a section number",
    "09": "an hour in a dated provenance line",
    "00": "a minute in a dated provenance line",
}


def visible_numbers():
    page = open(PAGE, encoding="utf-8").read()
    page = re.sub(r"<script[\s\S]*?</script>", " ", page)
    page = re.sub(r"<style[\s\S]*?</style>", " ", page)
    page = re.sub(r"<code[\s\S]*?</code>", " ", page)
    text = html.unescape(re.sub(r"<[^>]+>", " ", page))
    return re.findall(r"(?<![\w.])(\d[\d,]*(?:\.\d+)?)(?![\w])", text)


def main() -> int:
    found = visible_numbers()
    unknown = sorted({n for n in found if n.rstrip(",") not in CONSTANTS})
    if unknown:
        for n in unknown:
            print(
                "page numbers: %r is typed into the page and has no stated reason; derive it "
                "from a file in results/ or add it to CONSTANTS with why" % n,
                file=sys.stderr,
            )
        return 1
    print(
        "page numbers: %d literal(s) examined, %d distinct, every one a stated constant"
        % (len(found), len({n.rstrip(",") for n in found}))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
