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
# The commits carry the repo owner, never the agent. /etc/gitconfig on this box says
# "Instinct Agent", and `git commit --amend` keeps the old author, so pin both sides here
# and read them back before anything is pushed.
GIT_AUTHOR_NAME="Venkata Satya Samrudh Dwivedula"
GIT_AUTHOR_EMAIL="samrudhdwivedula12@gmail.com"
GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME"
GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
export GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL
git add -A
python3 "$(dirname "$0")/check_staged.py" --intends-all
git commit "$@"
git log -1 --format="authored by %an <%ae>, committed by %cn <%ce>"
