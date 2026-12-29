#!/usr/bin/env python3
"""Fail if a text colour in the stylesheet is below WCAG AA on its own ground.

The palette is emerald, stone and copper, and copper at #b4692f is 3.8:1 on the
stone ground: fine for a bar, a border or a fill, too light for 11px text. Rather
than trusting an eye, this reads the variables out of style.css and computes the
ratio for the ones that carry text.

4.5:1 is the AA threshold for small text; 3:1 is the threshold for large text and
for graphical objects, so a colour used only for a bar is listed as "graphic" and
held to 3:1.
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSS = os.path.join(ROOT, "style.css")

# variable -> (kind, grounds it is drawn on)
TEXT = "text"
GRAPHIC = "graphic"
ROLES = {
    "text": (TEXT, ["bg", "panel"]),
    "muted": (TEXT, ["bg", "panel"]),
    "muted-2": (TEXT, ["bg", "panel"]),
    "accent-text": (TEXT, ["bg", "panel"]),
    "severe": (TEXT, ["bg", "panel"]),
    "high": (TEXT, ["bg", "panel"]),
    "medium": (TEXT, ["bg", "panel"]),
    "low": (TEXT, ["bg", "panel"]),
    "ok": (TEXT, ["bg", "panel"]),
    "accent": (GRAPHIC, ["bg", "panel"]),
}


def variables():
    with open(CSS, encoding="utf-8") as fh:
        css = fh.read()
    block = css.split(":root {", 1)[1].split("}", 1)[0]
    return {m.group(1): m.group(2).strip() for m in re.finditer(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})", block)}


def luminance(colour):
    value = colour.lstrip("#")
    channels = [int(value[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def ratio(a, b):
    la, lb = luminance(a), luminance(b)
    high, low = max(la, lb), min(la, lb)
    return (high + 0.05) / (low + 0.05)


# colours written straight into a rule rather than as a variable: (label, text, ground, kind)
LITERAL_PAIRS = [
    ("the primary button's text on the accent fill", "#140800", "#b4692f", TEXT),
    ("the workspace button's text on the ink fill", "#fdfbf7", "#16231b", TEXT),
    ("the workspace button's text when it turns copper", "#140800", "#b4692f", TEXT),
]


def main() -> int:
    colours = variables()
    failures = []
    for name, (kind, grounds) in ROLES.items():
        colour = colours.get(name)
        if not colour:
            failures.append(f"--{name} is not defined in style.css")
            continue
        need = 4.5 if kind == TEXT else 3.0
        for ground_name in grounds:
            ground = colours.get(ground_name)
            if not ground:
                failures.append(f"--{ground_name} is not defined in style.css")
                continue
            got = ratio(colour, ground)
            state = "ok  " if got >= need else "FAIL"
            print(f"{state} --{name} {colour} on --{ground_name} {ground}: {got:.2f}:1 (needs {need}:1)")
            if got < need:
                failures.append(f"--{name} on --{ground_name} is {got:.2f}:1, below {need}:1")
    # the palette's graphic colours are not text colours: --accent is 4.2:1 on white,
    # which is fine for a bar or a border and not for a label. This caught a live case
    # (span.node-name in copper) that the variable list alone could not see.
    try:
        with open(CSS, encoding="utf-8") as fh:
            css = fh.read()
    except OSError as exc:
        failures.append(f"style.css is unreadable: {exc}")
        css = ""
    for name, (kind, _grounds) in ROLES.items():
        if kind != GRAPHIC:
            continue
        for match in re.finditer(r"color:\s*var\(--" + re.escape(name) + r"\)", css):
            line = css.count("\n", 0, match.start()) + 1
            print(f"FAIL --{name} is used as a text colour at style.css:{line}; it is a fill colour")
            failures.append(f"--{name} used as text at style.css:{line}")

    for label, text, ground, kind in LITERAL_PAIRS:
        need = 4.5 if kind == TEXT else 3.0
        got = ratio(text, ground)
        state = "ok  " if got >= need else "FAIL"
        print(f"{state} {label}: {got:.2f}:1 (needs {need}:1)")
        if got < need:
            failures.append(f"{label} is {got:.2f}:1, below {need}:1")
    if failures:
        for line in failures:
            print("  " + line)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
