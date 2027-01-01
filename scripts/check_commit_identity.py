#!/usr/bin/env python3
"""Every commit on this repository is his, and a clone that cannot see its history says so.

The rule is the owner's: commits on his public repositories carry his name and his address, not
an agent's and not a tool's. The fleet measured the other half of it on 2026-12-31 - four
repositories' identity guards read a --depth 1 clone, saw one commit, and printed a green line.
A true number and a false claim. So this guard refuses a shallow clone outright, with exit 3,
which is "cannot decide" rather than "the code is wrong".

    python3 scripts/check_commit_identity.py
    python3 scripts/check_commit_identity.py --limit 50   # newest fifty only

The enforcement is here and in CI, not in a hook: this machine sets core.hooksPath=/dev/null
in the environment, so no .git/hooks script runs anywhere. And a clone here is not
unconfigured - the system config /etc/gitconfig sets "Instinct Agent <agent@instinct.com>",
so a clone that never set its own identity would commit as the agent.
"""

from __future__ import annotations

import argparse
import subprocess
import sys

ROOT = "."
NAME = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"
# His GitHub web-editor addresses: a commit made in the browser is written by the forge as
# <handle>@users.noreply.github.com, and the owner counts those as his own. The rule is his
# handle or his gmail, not his gmail only.
NOREPLY = ("Samrudh2006@users.noreply.github.com", "samrudh2006@users.noreply.github.com")
HIS_EMAILS = (EMAIL,) + NOREPLY
# The GitHub handle is still him, but only with a noreply address: that is the pair the web editor
# writes and nobody's local clone produces by accident. With his gmail it is a clone that has
# `user.name` set to the handle, which is what three kavacham deltas arrived as on 2027-01-01 -
# and this guard passed every one of them, because it compared the email and accepted the handle
# as a name. `push.sh` refused all three. A guard that answers "fine" while the helper refuses is
# worse than no guard: the lane learns to distrust both. This now enforces what the helper does.
HANDLE = "Samrudh2006"
# The forge's own identity as committer, recorded on a pull-request merge made in the browser.
WEB_FLOW = ("GitHub", "noreply@github.com")


def _his_email(email: str) -> bool:
    return (email or "").strip().lower() in {e.lower() for e in HIS_EMAILS}


def _noreply(email: str) -> bool:
    return (email or "").strip().lower() in {e.lower() for e in NOREPLY}


def _his_pair(name: str, email: str) -> bool:
    """The name and the address together: the exact name with any of his addresses, or the handle
    with a noreply address - the pair the web editor writes. Nothing else."""
    if name == NAME:
        return True
    return name == HANDLE and _noreply(email)


def shallow_clone(root: str = ROOT) -> bool:
    out = subprocess.run(["git", "-C", root, "rev-parse", "--is-shallow-repository"],
                         capture_output=True, text=True)
    return out.stdout.strip() == "true"


def history(limit: int | None) -> list:
    args = ["git", "-C", ROOT, "log", "--format=%H%x00%an%x00%ae%x00%cn%x00%ce"]
    if limit:
        args.append("--max-count=%d" % limit)
    out = subprocess.run(args, capture_output=True, text=True)
    rows = []
    for line in out.stdout.splitlines():
        parts = line.split("\x00")
        if len(parts) == 5:
            rows.append(parts)
    return rows


def problems(rows: list) -> list:
    bad = []
    for sha, author, author_email, committer, committer_email in rows:
        short = sha[:7]
        if not _his_email(author_email):
            bad.append("%s: author email is %r, and every commit must be %s or his GitHub "
                       "web-editor address %s" % (short, author_email, EMAIL, NOREPLY[0]))
        elif not _his_pair(author, author_email):
            bad.append("%s: author is %r <%s>, and every commit must be %s <%s> - the handle is "
                       "allowed only with a users.noreply.github.com address, which is what the "
                       "web editor writes" % (short, author, author_email, NAME, EMAIL))
        if committer_email == WEB_FLOW[1] and committer == WEB_FLOW[0]:
            continue
        if not _his_email(committer_email):
            bad.append("%s: committer email is %r, and every commit must be %s or his GitHub "
                       "web-editor address %s" % (short, committer_email, EMAIL, NOREPLY[0]))
        elif not _his_pair(committer, committer_email):
            bad.append("%s: committer is %r <%s>, and every commit must carry %s <%s> - the "
                       "handle is allowed only with a users.noreply.github.com address"
                       % (short, committer, committer_email, NAME, EMAIL))
    return bad


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="fail when a commit is not his")
    parser.add_argument("--limit", type=int, default=None,
                        help="read only the newest N commits (default: all of them)")
    args = parser.parse_args(argv)

    if shallow_clone():
        # Named, not formatted: a count in a refusal can be zero or missing, and this branch is
        # only reached by a reader in a fresh shallow clone.
        print("REFUSED: this clone is shallow, so the commits in this clone are not the history "
              "this check reads. A shallow clone answers with the commits it has and reads green "
              "while seeing one. Fetch the full history - actions/checkout with fetch-depth: 0, "
              "or git fetch --unshallow - and run again.", file=sys.stderr)
        return 3

    rows = history(args.limit)
    if not rows:
        print("REFUSED: this clone has no commits to read", file=sys.stderr)
        return 3
    bad = problems(rows)
    for problem in bad:
        print("FAIL: %s" % problem, file=sys.stderr)
    if bad:
        return 1
    where = ("the last %d commits" % len(rows)) if args.limit else ("all %d commits" % len(rows))
    print("every one of %s is %s <%s> as author, and as committer except the forge's web merges"
          % (where, NAME, EMAIL))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
