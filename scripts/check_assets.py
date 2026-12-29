#!/usr/bin/env python3
"""Every image the page and the README point at exists in the repository.

A deleted file leaves a broken image and nothing fails: the page renders, the README renders,
and the only sign is a missing picture. This reads the src/srcset of every img and picture
source in index.html, and every markdown image in README.md, and checks the file is there.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def refs():
    page = open(os.path.join(ROOT, "index.html"), encoding="utf-8").read()
    for m in re.finditer(r'<img[^>]*\ssrc="([^"]+)"', page):
        yield "index.html", m.group(1)
    for m in re.finditer(r'<source[^>]*\ssrcset="([^"]+)"', page):
        yield "index.html", m.group(1)
    readme_path = os.path.join(ROOT, "README.md")
    if os.path.exists(readme_path):
        readme = open(readme_path, encoding="utf-8").read()
        for m in re.finditer(r'!\[[^\]]*\]\(([^)\s]+)', readme):
            yield "README.md", m.group(1)


def main() -> int:
    checked = 0
    missing = []
    for where, ref in refs():
        if ref.startswith(("http://", "https://", "data:", "#")):
            continue
        checked += 1
        if not os.path.exists(os.path.join(ROOT, ref.split("?")[0])):
            missing.append((where, ref))
    if missing:
        for where, ref in missing:
            print("assets: %s points at %s, which is not in the repository" % (where, ref), file=sys.stderr)
        return 1
    print("assets: %d image reference(s) checked, all present" % checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
