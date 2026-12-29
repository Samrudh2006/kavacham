#!/bin/sh
# Commit through this, not around it.
#
# After a sandbox restart a restored file can keep an older mtime, so git's stat cache
# calls it unchanged: `git add` skips it, `git status` reports a clean tree, and the
# commit ships without the edit. check_staged compares git hash-object against HEAD's
# blob per file, so a same-size edit cannot slip past.
#
# The file list is computed here and passed with --intends: the shared script's
# --intends-all reads `git diff --name-only` (empty once everything is staged) and
# returns 0 on an empty list, so it would examine nothing and print a pass.
#
# This sandbox passes -c core.hooksPath=/dev/null to every git command, so
# .githooks/pre-commit never runs here. The call below is what gates commits in this
# environment; the hook is there for a clone that runs hooks.
set -e
git add -A
files=$(git diff HEAD --name-only)
if [ -z "$files" ]; then
  echo "nothing differs from HEAD, so there is nothing to commit" >&2
  exit 1
fi
python3 "$(dirname "$0")/check_staged.py" --intends $files
git commit "$@"
