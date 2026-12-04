# HANDOFF

## Last updated
2026-12-04, base commit af76fe9 (this file is updated in the commit that follows it; see `git log -1 -- HANDOFF.md`)

## Goal of this stream of work
Set up the repository structure and the private/public release separation.

## Done
- Created folder structure, CLAUDE.md, CURRENT.md, HANDOFF.md, decision template, .gitignore, .claude/settings.json, README.md.
- Added .gitattributes export-ignore rules (bare `dir` plus `dir/**` patterns, so folders and their files are both excluded) and scripts/internal/release.sh; verified with a test export.

## In progress
Nothing. Stopped after narrowing all allowlisted permissions to exact commands (git: read-only; pytest: still runs repo test code).

## Next step
Owner confirms research question, target venue, and repo visibility; then start the RESEARCH phase.

## Things tried that failed (do not retry without a new reason)
- None yet.

## Open questions
- Research question? [PLACEHOLDER]
- Target venue? [PLACEHOLDER]
- Keep repo private until the venue review period ends?
