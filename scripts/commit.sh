#!/bin/sh
# Commit through this, not around it.
#
# After a sandbox restart a restored file can keep an older mtime, so git's stat cache
# calls it unchanged: `git add` skips it, `git status` reports a clean tree, and the
# commit ships without the edit. check_staged compares git hash-object against HEAD's
# blob per file, so a same-size edit cannot slip past, and it says what core.checkStat
# is set to. Run: scripts/commit.sh -m "message"
set -e
git add -A
python3 "$(dirname "$0")/check_staged.py" --intends-all
git commit "$@"
