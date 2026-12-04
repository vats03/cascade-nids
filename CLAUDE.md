# CLAUDE.md

## Project
- Goal / research question: [PLACEHOLDER: research question not yet provided]
- Target venue: [PLACEHOLDER: venue not yet provided] [UNVERIFIED]. Venue details must be verified in the RESEARCH phase.

Read CURRENT.md and HANDOFF.md before any task.

## Phases (in order; do not skip ahead)
1. RESEARCH: venue requirements (deadlines, page limits, anonymity, artifact policy), related work, prior art. Save to docs/research/. Every venue fact must cite its source URL and retrieval date. Mark anything unverified as [UNVERIFIED].
2. DESIGN: problem statement, threat model, baselines, metrics. Record each decision as a dated file in docs/decisions/.
3. BUILD: code in src/, configs in configs/, runs in experiments/.
4. EVALUATE: results in results/ as summary tables, each linked to a commit hash and config file.
5. WRITE: paper in paper/.

## Rules
- Never put "final", "v2", or "new" in a filename. Use git tags and update CURRENT.md instead.
- Do not commit datasets, API keys, credentials, or raw model outputs. Use manifests with checksums.
- Before declaring code or an experiment working, run the tests or validation and show the actual output.
- Do not claim a result or feature that is not in the repo and verified.
- Do not change the evaluation set, metrics, or baselines once a tag exists without asking the project owner first.
- Writing style: do not use em dashes.
- Public-facing files (src/, configs/, results/, paper/, README.md) must not contain
  author names, emails, usernames, absolute local paths, or links to internal files.
  Internal files (CLAUDE.md, CURRENT.md, HANDOFF.md, docs/research/, docs/decisions/)
  are never referenced from public-facing files.
- Release exports: run `scripts/internal/release.sh <git-tag> <output-dir>` from the repo root. Export exclusions live in .gitattributes.

## Session workflow
At the end of each work unit, update HANDOFF.md, then commit (use `WIP: <summary>` if unfinished) and push.
