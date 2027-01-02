#!/usr/bin/env python3
"""Every guard in this repository is proved able to fail, one planted fault at a time.

A guard nobody has seen fail is a guard nobody knows can fail. This repository had thirteen
guards and no case for any of them until 2026-12-31, so every claim that one of them "catches"
something was untested: not wrong, just unproven. The shape is taken from keyhawk's harness,
which is the mature one - a register with a reason per entry, a floor that cannot be lowered, a
clean-tree check before any fault is planted, and a mutation that must change the bytes it names.

Each case copies the repository to a temporary directory, plants one fault, commits it there (the
README guard reads HEAD, so an uncommitted fault is invisible to it), runs the guard, and asks for
a non-zero exit whose output carries the expected phrase. A guard that passes on its own planted
fault fails this harness, and so does a mutation that changed nothing.

A guard that cannot be moved by a planted fault is named in EXCEPTIONS with the reason, and the
number of exceptions is printed every run: an exception list that grows quietly is how a harness
stops meaning anything.

    python3 scripts/check_guards_fail.py
    python3 scripts/check_guards_fail.py --list     # what has a case and what does not
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
CONFIG = os.path.join(SCRIPTS, "guards_fail.json")

# A guard whose subject is the real repository rather than a copy cannot be moved by a fault
# planted in a copy: the copy does not carry what it reads. Each entry says which of the two.
EXCEPTIONS = {
    "check_commit_identity.py":
        "reads the real repository's whole history; a copy's history is the copy's, so a planted "
        "identity proves nothing about the commits that are published",
    "check_svg_claims.py":
        "this repository has no SVG and no docs/svg-claims.json, so the guard examines nothing "
        "here and a planted fault has nowhere to land; it reports ADVISORY and runs in the sweep, "
        "not in ci",
    "check_staged.py":
        "reads the real index - which paths are staged, and against which HEAD; a copy has an "
        "index of its own and no staging to inspect",
}


def copy_repository(into: str) -> str:
    """A full copy, .git included: three of these guards read HEAD rather than the working tree."""
    target = os.path.join(into, "repo")
    shutil.copytree(ROOT, target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return target


def run_guard(root: str, name: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, os.path.join("scripts", name)],
                          cwd=root, capture_output=True, text=True)


def commit(root: str, message: str) -> None:
    env = dict(os.environ, GIT_AUTHOR_NAME="Guard Case", GIT_AUTHOR_EMAIL="case@example.invalid",
               GIT_COMMITTER_NAME="Guard Case", GIT_COMMITTER_EMAIL="case@example.invalid")
    for cmd in (["git", "add", "-A"], ["git", "commit", "-qm", message]):
        subprocess.run(cmd, cwd=root, check=True, capture_output=True, env=env)


def edit(root: str, rel: str, old: str, new: str) -> str:
    """Replace exactly one occurrence, and refuse if the text is not there to replace."""
    path = os.path.join(root, rel)
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    if old not in text:
        raise SystemExit("the case for %s cannot be planted: %r is not in %s" % (rel, old, rel))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text.replace(old, new, 1))
    return rel


# --- the faults ---------------------------------------------------------------------------

def missing_image(root: str) -> None:
    edit(root, "index.html", 'src="docs/card-aplus.png"', 'src="docs/no-such-card.png"')
    commit(root, "case: an image the page asks for is not in the repository")


def a_drawn_number_with_no_claims_file(root: str) -> None:
    """Draw a number into an SVG in a tree that has no docs/svg-claims.json.

    That is cannot-decide, not nothing-to-check: the picture states a figure and no file
    owns it. The guard used to call this an advisory and exit 0.
    """
    path = os.path.join(root, "docs", "planted.svg")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write('<svg xmlns="http://www.w3.org/2000/svg"><text>42 rules</text></svg>\n')
    commit(root, "case: a number drawn with no claims file to own it")


def a_guard_no_workflow_runs_that_fails(root: str) -> None:
    """Plant a guard on disk that no workflow names, and that fails when it runs.

    check_unnamed_guards.py reads the workflows to find what they do not name, then runs
    it. A guard that is unnamed and broken is the state the repository was in for four
    guards before this check existed, and nothing noticed.
    """
    path = os.path.join(root, "scripts", "check_planted_by_the_case.py")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write('#!/usr/bin/env python3\n"""Planted by the harness."""\n\n'
                     'import sys\n\nprint("planted: this guard fails")\nsys.exit(1)\n')
    commit(root, "case: a guard no workflow names, and it fails")


def stamp_names_a_commit_that_is_not_here(root: str) -> None:
    path = os.path.join(root, "build.json")
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
    doc["sha"] = "0" * 40
    doc["short"] = "0000000"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=2)
    commit(root, "case: the stamp names a commit this repository does not have")


def readme_row_states_a_figure_its_source_lacks(root: str) -> None:
    # 8888 is a value the row's own source cannot carry, checked by the guard's resolver before
    # the fault is planted: a mutation to a value the source holds proves nothing at all.
    sys.path.insert(0, os.path.join(root, "scripts"))
    import check_readme_row_numbers as resolver  # noqa: E402  - the guard's own resolver
    known = resolver.source_numbers(root, "", "results/misp.json", "attributes", {}) or set()
    if "8888" in known:
        raise SystemExit("results/misp.json carries 8888, so planting it proves nothing")
    print("  sentinel 8888 carried by this row's source (%s)? no" % (", ".join(sorted(known)) or "nothing"))
    edit(root, "README.md", "| 34 attributes", "| 8888 attributes")
    commit(root, "case: a README row states a figure its source does not carry")


def unverified_exit_returns_zero(root: str) -> None:
    path = os.path.join(root, "scripts", "check_unverified_exit.py")
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().split("\n")
    for index, line in enumerate(lines):
        if "print(" in line and ("unverified" in line or "could not" in line):
            indent = line[:len(line) - len(line.lstrip())]
            lines.insert(index + 1, indent + "return 0")
            break
    else:
        raise SystemExit("no unverified branch to plant a zero exit under")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    commit(root, "case: a check that could not run reports success")


def a_number_typed_into_the_page(root: str) -> None:
    edit(root, "index.html", "</body>", "<p>424242</p>\n</body>")
    commit(root, "case: a number typed into the page with no reason")


def a_text_colour_below_contrast(root: str) -> None:
    edit(root, "style.css", "--text: #16231b;", "--text: #d8ded8;")
    commit(root, "case: a text colour below WCAG AA on its own ground")


def a_figure_facts_contradicts(root: str) -> None:
    edit(root, "FACTS.md", "17 findings across 13 hosts, as of 2027-01-01.", "19 findings across 13 hosts, as of 2027-01-01.")
    commit(root, "case: a figure in FACTS.md the run does not support")


def a_claim_the_page_no_longer_carries(root: str) -> None:
    edit(root, "index.html", 'id="limits"', 'id="limits-removed"')
    commit(root, "case: the page no longer carries a claim its history makes")


def a_figure_with_no_coverage_row(root: str) -> None:
    path = os.path.join(root, "docs", "facts-coverage.json")
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
    doc["rows"] = doc["rows"][1:]
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=2)
    commit(root, "case: a figure line with no row saying who checks it")


def a_rubric_the_run_did_not_use(root: str) -> None:
    path = os.path.join(root, "results", "measurement.json")
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
    check = sorted(doc["rubric"])[0]
    doc["rubric"][check]["points"] += 1
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=2)
    commit(root, "case: the rubric in the record differs from the rubric the tool prints")


def a_crlf_in_a_tracked_file(root: str) -> None:
    path = os.path.join(root, "README.md")
    with open(path, "rb") as handle:
        data = handle.read()
    with open(path, "wb") as handle:
        handle.write(data.replace(b"\n", b"\r\n", 1))
    commit(root, "case: a tracked text file holds CRLF")


def a_checkout_that_converts(root: str) -> None:
    edit(root, ".gitattributes", "* -text", "* text")
    commit(root, "case: the checkout converts line endings")


def _a_commit_so_the_worktree_fault_has_a_head(root: str) -> None:
    """Move HEAD without touching the file the fault is planted in.

    The harness refuses a mutation that changes no commit, and for every other guard here that
    is right: the fault has to be in a commit to be visible. This guard's question is about the
    part of the tree no commit contains, so the fault is planted after a commit and left
    uncommitted. The commit is what the fault is measured against.
    """
    path = os.path.join(root, "case-notes.txt")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("a file this case commits so HEAD moves\n")
    commit(root, "case: a commit, so the worktree fault has something to differ from")


def a_worktree_edit_the_commit_does_not_contain(root: str) -> None:
    """Edit a tracked file and leave the edit out of the index."""
    _a_commit_so_the_worktree_fault_has_a_head(root)
    path = os.path.join(root, "README.md")
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text + "\nplanted: an edit the commit will not contain\n")


def a_tracked_file_deleted_from_the_worktree(root: str) -> None:
    """Delete a tracked file and leave the deletion out of the index.

    The deletion is the half a guard written as a content comparison never reaches: there is no
    file to compare, so the path drops out of the population unless it is counted, and a guard
    whose population shrinks when something goes wrong cannot fail.
    """
    _a_commit_so_the_worktree_fault_has_a_head(root)
    os.unlink(os.path.join(root, "docs", "COMPARISON.md"))


# The other half of a verdict: a guard that must PASS, and must say why. A branch that
# reports "nothing to check" and exits 0 is only honest if it is exercised, and a case
# that requires the phrase is what keeps it from drifting back into "this is not a pass".
PASSES = [
    ("check_svg_claims.py",
     "a tree whose pictures state no number passes, saying there is nothing to check",
     "nothing to check"),
]


CASES = [
    ("check_assets.py", "an image the page asks for is not in the repository",
     missing_image, "no-such-card"),
    ("check_build_stamp.py", "the stamp names a commit this repository does not have",
     stamp_names_a_commit_that_is_not_here, "build.json"),
    ("check_readme_row_numbers.py", "a README row states a figure its source does not carry",
     readme_row_states_a_figure_its_source_lacks, "STALE"),
    ("check_unverified_exit.py", "a check that could not run reports success",
     unverified_exit_returns_zero, "unverified"),
    ("check_page_numbers.py", "a number typed into the page with no reason",
     a_number_typed_into_the_page, "typed into the page"),
    ("check_contrast.py", "a text colour below WCAG AA on its own ground",
     a_text_colour_below_contrast, "below"),
    ("check_facts_numbers.py", "a figure in FACTS.md the run does not support",
     a_figure_facts_contradicts, "the run says"),
    ("check_page_claims.py", "the page no longer carries a claim its history makes",
     a_claim_the_page_no_longer_carries, "not found"),
    ("check_facts_coverage.py", "a figure line with no row saying who checks it",
     a_figure_with_no_coverage_row, "no coverage row"),
    ("check_facts_commands.py", "the rubric in the record differs from the rubric the tool prints",
     a_rubric_the_run_did_not_use, "the run used"),
    ("check_checkout_bytes.py", "a tracked text file holds CRLF",
     a_crlf_in_a_tracked_file, "CRLF"),
    ("check_checkout_bytes.py", "the checkout converts line endings",
     a_checkout_that_converts, "does not carry"),
    ("check_worktree_matches_index.py", "a tracked file edited and left out of the commit",
     a_worktree_edit_the_commit_does_not_contain, "differs from the blob"),
    ("check_worktree_matches_index.py", "a tracked file deleted from the worktree",
     a_tracked_file_deleted_from_the_worktree, "differs from the blob"),
    ("check_unnamed_guards.py", "a guard no workflow names, and it fails when it runs",
     a_guard_no_workflow_runs_that_fails, "check_planted_by_the_case"),
    ("check_svg_claims.py", "a number drawn with no claims file to own it",
     a_drawn_number_with_no_claims_file, "CANNOT DECIDE"),
]


def guards() -> list:
    return sorted(name for name in os.listdir(SCRIPTS)
                  if name.startswith("check_") and name.endswith(".py")
                  and name != "check_guards_fail.py")


def floor() -> int:
    """The number of cases that must prove a guard can fail.

    Read before a single file is touched, and refused rather than defaulted: a config that
    cannot be read used to drop this kind of floor to 1 in silence elsewhere in the fleet.
    """
    try:
        with open(CONFIG, encoding="utf-8") as handle:
            return int(json.load(handle).get("floor", 1))
    except OSError as exc:
        raise SystemExit("REFUSED: %s cannot be read (%s), so no count here can be called "
                         "passing or failing" % (CONFIG, exc))
    except ValueError as exc:
        raise SystemExit("REFUSED: %s is not valid JSON (%s); defaulting to 1 would quietly "
                         "weaken the floor" % (CONFIG, exc))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="say what has a case")
    args = parser.parse_args(argv)

    covered = {name for name, _, _, _ in CASES}
    missing = [name for name in guards() if name not in covered and name not in EXCEPTIONS]
    stated = floor()

    if args.list:
        for name in guards():
            state = "case" if name in covered else ("excepted" if name in EXCEPTIONS else "no case yet")
            print("%-32s %s" % (name, state))
        return 0

    # The floor is a ratchet only while it cannot be lowered: it is the number of cases this file
    # declares, so deleting a case is a red build rather than a quieter run.
    if stated != len(CASES):
        print("STALE guards_fail.json states a floor of %d and this file declares %d case(s); a "
              "floor below that number lets a case be deleted without a red build"
              % (stated, len(CASES)), file=sys.stderr)
        return 1

    failures = 0
    proved = 0
    workdir = tempfile.mkdtemp(prefix="guards-fail-")
    try:
        clean = copy_repository(workdir)
        for name in guards():
            if name in EXCEPTIONS:
                continue
            result = run_guard(clean, name)
            if result.returncode != 0:
                print("NOT CLEAN %s exits %d on an untouched copy, so a fault planted in it "
                      "proves nothing: %s"
                      % (name, result.returncode,
                         (result.stdout + result.stderr).strip().splitlines()[-1:] or [""])[0],
                      file=sys.stderr)
                failures += 1
        passing = 0
        for name, what, expect in PASSES:
            result = run_guard(clean, name)
            output = (result.stdout + result.stderr)
            if result.returncode != 0:
                print("MISS %-32s %s: exits %d on a tree with nothing to check"
                      % (name, what, result.returncode), file=sys.stderr)
                failures += 1
            elif expect.lower() not in output.lower():
                print("MISS %-32s %s: it passed without saying %r"
                      % (name, what, expect), file=sys.stderr)
                failures += 1
            else:
                passing += 1
                print("ok   %-32s %s" % (name, what))
        for name, what, plant, expect in CASES:
            case_dir = tempfile.mkdtemp(prefix="case-", dir=workdir)
            root = copy_repository(case_dir)
            before = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"],
                                    capture_output=True, text=True).stdout.strip()
            plant(root)
            after = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip()
            if before == after:
                print("MISS %-32s %s: the mutation changed nothing, so the case proves nothing"
                      % (name, what), file=sys.stderr)
                failures += 1
                continue
            result = run_guard(root, name)
            output = (result.stdout + result.stderr)
            if result.returncode == 0:
                print("MISS %-32s %s: the guard passed on the planted fault" % (name, what),
                      file=sys.stderr)
                failures += 1
            elif expect and expect.lower() not in output.lower():
                print("MISS %-32s %s: it failed, but not for the planted reason (%r absent)"
                      % (name, what, expect), file=sys.stderr)
                failures += 1
            else:
                proved += 1
                print("ok   %-32s %s" % (name, what))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    print("%d of %d case(s) prove a guard can fail, and %d prove one passes for the stated "
          "reason; %d guard(s) have a case, %d are excepted with a reason, %d have neither"
          % (proved, len(CASES), passing, len(covered), len(EXCEPTIONS), len(missing)))
    if missing:
        print("no case yet: %s" % ", ".join(missing))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
