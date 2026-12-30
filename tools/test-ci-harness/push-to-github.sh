#!/usr/bin/env bash
# One-command push of this pack to a new private GitHub repo.
# Prerequisite (one-time, ~30 seconds, Leo only): create the EMPTY private
# repo in the GitHub UI:  https://github.com/organizations/Metis-Avionics/repositories/new
#   name: mitred-harness-ci   visibility: Private   (do NOT add README/.gitignore)
# Then run this script from the ci-harness/ directory:  bash push-to-github.sh
set -euo pipefail
cd "$(dirname "$0")"

REPO_URL="https://github.com/Metis-Avionics/mitred-harness-ci.git"

if [ ! -d .git ]; then
  git init -b main
fi
git add -A
git -c user.name="E57" -c user.email="e57@localhost" commit -m "Blocked-handover CI harness pack (11 programmes, matrix workflow)" || echo "nothing new to commit"
if git remote get-url origin >/dev/null 2>&1; then
  git remote set-url origin "$REPO_URL"
else
  git remote add origin "$REPO_URL"
fi
git push -u origin main
echo
echo "Pushed. Next: open the repo -> Actions -> blocked-handover-harness -> Run workflow."
