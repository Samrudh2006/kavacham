#!/usr/bin/env python3
"""Write or check the page's build stamp against the commits that changed what a reader fetches.

`build.json` names the commit the served page was built from. Two things make that a claim worth
checking, and both are checked here:

  the stamped commit is **at or after** the newest commit that changed a served file - so the page
  a reader gets is the page at that commit, not an older one. Not *equal to*: a commit that changes
  only a script or a test carries the same page, and a rule demanding equality fails a correct
  stamp, which teaches people to ignore the check;
  the stamped commit is an **ancestor of HEAD** - a commit this repository has and this checkout has
  reached.

What it closes: a stamp workflow that declines to push when main has moved leaves `build.json` one
landing behind, and until now nothing failed - the gap was silent. With this check that state is a
red build, so the stamp is either current or it is a defect.

    python3 scripts/stamp.py              # write build.json for HEAD
    python3 scripts/stamp.py --check      # is the stamp current and reachable?
    python3 scripts/stamp.py --self-test  # four cases, including the one that must pass
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import served  # noqa: E402  - one list of served files, read by the check as well

ROOT = served.ROOT
STAMP = os.path.join(ROOT, "build.json")


def git(root: str, *args: str) -> str:
    result = subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else ""


def newest_served_change(root: str) -> str:
    """The newest commit that changed a file a reader downloads."""
    files = served.served_files(root)
    if not files:
        raise SystemExit("stamp: no served file to look at, so the stamp cannot be checked")
    return git(root, "log", "-1", "--format=%H", "--", *files)


def is_ancestor(root: str, older: str, newer: str) -> bool:
    return subprocess.run(["git", "-C", root, "merge-base", "--is-ancestor", older, newer],
                          capture_output=True).returncode == 0


def check(root: str = ROOT, stamp_path: str = STAMP, quiet: bool = False) -> int:
    try:
        with open(stamp_path, encoding="utf-8") as handle:
            doc = json.load(handle)
    except OSError as exc:
        print("FAIL build.json cannot be read: %s" % exc, file=sys.stderr)
        return 1
    except ValueError as exc:
        print("FAIL build.json does not parse: %s" % exc, file=sys.stderr)
        return 1
    sha = str(doc.get("sha") or "")
    if not sha:
        print("FAIL build.json names no sha", file=sys.stderr)
        return 1
    if git(root, "rev-parse", "--is-shallow-repository") == "true":
        print("cannot decide: this is a shallow clone, so the newest served change and the stamped "
              "commit cannot both be read; fetch the history and run it again", file=sys.stderr)
        return 3
    newest = newest_served_change(root)
    head = git(root, "rev-parse", "HEAD")
    if not newest or not head:
        print("cannot decide: this checkout has no history to compare the stamp with",
              file=sys.stderr)
        return 3
    if subprocess.run(["git", "-C", root, "cat-file", "-e", sha + "^{commit}"],
                      capture_output=True).returncode != 0:
        print("FAIL build.json names %s, which this repository does not have" % sha[:7],
              file=sys.stderr)
        return 1
    if not is_ancestor(root, newest, sha):
        print("FAIL build.json names %s, which is before the newest commit that changed a served "
              "file (%s): the page a reader gets is not the page at that commit"
              % (sha[:7], newest[:7]), file=sys.stderr)
        return 1
    if not is_ancestor(root, sha, head):
        print("FAIL build.json names %s, which this checkout has not reached (HEAD is %s)"
              % (sha[:7], head[:7]), file=sys.stderr)
        return 1
    if not quiet:
        print("build stamp: %s is at or after the newest served change %s, and an ancestor of "
              "HEAD %s" % (sha[:7], newest[:7], head[:7]))
    return 0


def files_map(root: str = ROOT) -> dict:
    """{path as served: sha256 of its bytes} for every served file.

    A stamp that names a commit and nothing else cannot prove what the site serves: a reader can
    resolve the commit and still be handed a different byte, and nothing in this record would
    disagree. The map is generated from the same list the stamp and its check already read, so it
    cannot drift from what "served" means here, and it is written from the working tree the stamp
    commit carries.

    The key is the repository path, which is the path a reader requests: this repository's Pages
    root is the repository root, and `docs/` is served as a subdirectory of it - the page draws
    `docs/*.png` at `/docs/*.png`. Stripping `docs/` was wrong and the served-files check caught it
    the same day: six images answered 404 at the path the record named while the record called them
    served.
    """
    found = {}
    for path in served.served_files(root):
        full = os.path.join(root, path)
        with open(full, "rb") as handle:
            found[path] = hashlib.sha256(handle.read()).hexdigest()
    return found

def write(root: str = ROOT, stamp_path: str = STAMP) -> int:
    sha = git(root, "rev-parse", "HEAD")
    if not sha:
        print("stamp: HEAD cannot be read", file=sys.stderr)
        return 1
    remote = git(root, "config", "--get", "remote.origin.url").rstrip("/")
    slug = remote.split("github.com/")[-1].removesuffix(".git") or "unknown/unknown"
    doc = {
        "sha": sha,
        "short": sha[:7],
        "commit": "https://github.com/%s/commit/%s" % (slug, sha),
        "branch": git(root, "rev-parse", "--abbrev-ref", "HEAD") or "main",
        "written_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        # the run that wrote it, when a workflow is the writer: the field the stamp workflow used to
        # write itself, kept here so the single writer produces the same record it always did
        "run": ("%s/%s/actions/runs/%s" % (os.environ.get("GITHUB_SERVER_URL",
                                                          "https://github.com"),
                                           os.environ.get("GITHUB_REPOSITORY", slug),
                                           os.environ["GITHUB_RUN_ID"])
                if os.environ.get("GITHUB_RUN_ID") else ""),
        # every served file by the bytes a reader is handed, so the record proves the site and not
        # only the commit it was built from
        "files": files_map(root),
    }
    with open(stamp_path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print("stamped %s" % doc["short"])
    return 0


def self_test() -> int:
    """Four cases, run in throwaway repositories: three that must fail, one that must pass."""
    failures = 0

    def repo():
        root = tempfile.mkdtemp(prefix="stamp-case-")
        os.makedirs(os.path.join(root, "scripts"))
        with open(os.path.join(root, "scripts", "served.json"), "w", encoding="utf-8") as handle:
            json.dump({"patterns": ["index.html", "*.js"]}, handle)
        for rel, text in (("index.html", "<html>one</html>\n"), ("app.js", "console.log(1)\n"),
                          ("README.md", "prose\n")):
            with open(os.path.join(root, rel), "w", encoding="utf-8", newline="") as handle:
                handle.write(text)
        env = dict(os.environ, GIT_AUTHOR_NAME="case", GIT_AUTHOR_EMAIL="case@e.invalid",
                   GIT_COMMITTER_NAME="case", GIT_COMMITTER_EMAIL="case@e.invalid")
        for cmd in (["git", "init", "-q"], ["git", "add", "-A"], ["git", "commit", "-qm", "one"]):
            subprocess.run(cmd, cwd=root, check=True, capture_output=True, env=env)
        return root, env

    def commit(root, env, message):
        subprocess.run(["git", "add", "-A"], cwd=root, check=True, capture_output=True, env=env)
        subprocess.run(["git", "commit", "-qm", message], cwd=root, check=True,
                       capture_output=True, env=env)
        return git(root, "rev-parse", "HEAD")

    def stamp_for(root, sha):
        with open(os.path.join(root, "build.json"), "w", encoding="utf-8") as handle:
            json.dump({"sha": sha, "short": sha[:7],
                       "commit": "https://example.invalid/" + sha,
                       "written_at": "2026-12-31T00:00:00Z"}, handle)

    cases = []

    root, env = repo()
    head = git(root, "rev-parse", "HEAD")
    stamp_for(root, head)
    cases.append(("a stamp naming HEAD passes", root, 0))

    root2, env2 = repo()
    with open(os.path.join(root2, "README.md"), "a", encoding="utf-8") as handle:
        handle.write("edited\n")
    commit(root2, env2, "a documentation change")
    stamp_for(root2, git(root2, "rev-parse", "HEAD"))
    cases.append(("a stamp in a commit that changed only prose passes", root2, 0))

    root3, env3 = repo()
    earlier = git(root3, "rev-parse", "HEAD")
    with open(os.path.join(root3, "index.html"), "w", encoding="utf-8", newline="") as handle:
        handle.write("<html>two</html>\n")
    commit(root3, env3, "the page changes")
    stamp_for(root3, earlier)
    cases.append(("a stamp older than the page's last change fails", root3, 1))

    root4, env4 = repo()
    stamp_for(root4, "0" * 40)
    cases.append(("a stamp naming a commit that does not exist fails", root4, 1))

    # The fourth case is the one that matters: a rule that fails a correct stamp is worse than no
    # rule. A page change lands together with a stamp naming the commit it landed in, and the
    # check has to pass - that is the normal case, and the one that would otherwise turn into a
    # red nobody reads.
    root5, env5 = repo()
    with open(os.path.join(root5, "index.html"), "w", encoding="utf-8", newline="") as handle:
        handle.write("<html>three</html>\n")
    subprocess.run(["git", "add", "-A"], cwd=root5, check=True, capture_output=True, env=env5)
    landed = subprocess.run(["git", "commit", "-qm", "the page changes and carries its stamp"],
                            cwd=root5, check=True, capture_output=True, env=env5)
    head5 = git(root5, "rev-parse", "HEAD")
    stamp_for(root5, head5)
    commit(root5, env5, "stamp")
    cases.append(("a page change that lands with a stamp for it passes", root5, 0))

    for what, root, expected in cases:
        served.ROOT = root
        got = check(root, os.path.join(root, "build.json"), quiet=True)
        ok = got == expected
        print("%s %s (expected exit %d, got %d)" % ("ok  " if ok else "FAIL", what, expected, got))
        failures += 0 if ok else 1
        shutil.rmtree(root, ignore_errors=True)
    served.ROOT = ROOT
    print("%d of %d case(s) prove the stamp check decides" % (len(cases) - failures, len(cases)))
    return 1 if failures else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="check rather than write")
    parser.add_argument("--self-test", action="store_true", help="prove the check can decide")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    return check() if args.check else write()


if __name__ == "__main__":
    sys.exit(main())
