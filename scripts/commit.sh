#!/bin/sh
# Commit through this, not around it.
#
# After a sandbox restart a restored file can keep an older mtime, so git's stat cache
# calls it unchanged: `git add` skips it, `git status` reports a clean tree, and the
# commit ships without the edit. check_staged compares git hash-object against HEAD's
# blob per file, so a same-size edit cannot slip past, and it says what core.checkStat
# is set to.
#
# The check runs BEFORE the add on purpose: --intends-all reads `git diff --name-only`,
# which lists unstaged changes, so running it after `git add -A` would examine nothing
# and print a pass. Run: scripts/commit.sh -m "message"
set -e
# the pre-add run is informational: unstaged changes are expected here, and failing on
# them would block the very commit that stages them
python3 "$(dirname "$0")/check_staged.py" --intends-all || true
git add -A
python3 "$(dirname "$0")/check_staged.py" --intends-all
git commit "$@"
