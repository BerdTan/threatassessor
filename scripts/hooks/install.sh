#!/bin/bash
# Install the repo's git hooks into this clone (CR-3, Entry 330). Undo: git config --unset core.hooksPath
cd "$(git rev-parse --show-toplevel)" || exit 2
chmod +x scripts/hooks/pre-commit scripts/leakguard/standing.sh 2>/dev/null
git config core.hooksPath scripts/hooks && echo "hooks installed: core.hooksPath=scripts/hooks (pre-commit leak guard)"
