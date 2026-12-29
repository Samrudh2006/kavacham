#!/bin/sh
# Commit through this, not around it.
#
# After a sandbox restart a restored file can keep an older mtime, so git's stat cache
# calls it unchanged: `git add` skips it, `git status` reports a clean tree, and the
# commit ships without the edit. check_staged compares git hash-object against HEAD's
# blob per file, so a same-size edit cannot slip past, and it says what core.checkStat
# is set to.
#
# The check runs AFTER the add on purpose: --intends-all reads `git diff HEAD --name-only`,
# everything the commit would carry, so a file git silently failed to stage shows up as
# "differs from HEAD but is not staged". Run: scripts/commit.sh -m "message"
#
# This sandbox passes -c core.hooksPath=/dev/null to every git command, so .githooks/pre-commit
# never runs here. The explicit call below is what actually gates commits in this environment;
# the hook is there for a clone that does run hooks.
set -e
git add -A
# --intends-all reads `git diff --name-only`, which is empty once everything is staged,
# so the gate names the staged files itself. A run that examined nothing is not a pass.
python3 "$(dirname "$0")/check_staged.py" --intends-all
git commit "$@"
