#!/bin/sh
# Commit through this, not around it.
#
# After a sandbox restart a restored file can keep an older mtime, so git's stat cache
# calls it unchanged: `git add` skips it, `git status` reports a clean tree, and the
# commit ships without the edit. check_staged compares git hash-object against HEAD's
# blob per file, so a same-size edit cannot slip past.
#
# The shared check_staged reads `git diff HEAD --name-only` itself now, so --intends-all
# sees staged and unstaged alike; it is the same call the pre-commit hook makes.
#
# This sandbox passes -c core.hooksPath=/dev/null to every git command, so
# .githooks/pre-commit never runs here. The call below is what gates commits in this
# environment; the hook is there for a clone that runs hooks.
set -e
git add -A
python3 "$(dirname "$0")/check_staged.py" --intends-all
git commit "$@"
