#!/usr/bin/env bash
# Usage: scripts/internal/release.sh <git-tag> <output-dir>
set -euo pipefail

TAG="$1"
OUT="$2"

if [ -n "$(git status --porcelain)" ]; then
  echo "Working tree is dirty. Commit or stash first." >&2
  exit 1
fi

git rev-parse --verify "$TAG" >/dev/null
mkdir -p "$OUT"
git archive --format=tar "$TAG" | tar -x -C "$OUT"

echo "Exported $TAG to $OUT"
echo "Review $OUT for names, emails, paths, or keys before publishing."
