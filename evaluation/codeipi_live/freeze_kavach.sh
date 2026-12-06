#!/bin/zsh
# Export one Kavach commit to a frozen folder for the CodeIPI run (docs/codeipi-run-plan.md section 2, deviation 2).
#   evaluation/codeipi_live/freeze_kavach.sh <commit-or-branch> [repo]
# Writes ~/Desktop/kavach-data/unseen-asr/kavach-<sha12>/ and kavach-<sha12>.FROZEN (commit + tree hash).
# Refuses to overwrite an existing folder. Pass the folder to run.py as --kavach-root.
set -eu
REF=$1
REPO=${2:-$HOME/Desktop/Kavach-Revamp}
SHA=$(git -C "$REPO" rev-parse "$REF^{commit}")
TREE=$(git -C "$REPO" rev-parse "$SHA^{tree}")
DEST=$HOME/Desktop/kavach-data/unseen-asr/kavach-${SHA[1,12]}
if [[ -e $DEST ]]; then echo "exists: $DEST" >&2; exit 1; fi
mkdir -p "$DEST"
git -C "$REPO" archive "$SHA" | tar -x -C "$DEST"
echo "$SHA tree $TREE (from $REF, $(date '+%Y-%m-%d %H:%M %Z'))" > "$DEST.FROZEN"
echo "$DEST"
