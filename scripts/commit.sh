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
# --intends-all reads `git diff --name-only`, which is empty once everything is staged,
# so the gate names the staged files itself. A run that examined nothing is not a pass.
staged=$(git diff --cached --name-only)
if [ -z "$staged" ]; then
  echo "nothing staged, so there is nothing to commit" >&2
  exit 1
fi
python3 "$(dirname "$0")/check_staged.py" --intends $staged
git commit "$@"
