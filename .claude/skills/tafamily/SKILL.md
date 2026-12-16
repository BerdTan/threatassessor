---
name: tafamily
description: Deterministic orphan check for the TA family. Reads docs/FAMILY.yaml and fails when a skill, open ADR, roadmap item or managed-agent module belongs to no named family member, or when the registry points at something that no longer exists. No LLM, read-only.
allowed-tools: Bash(python3:*)
---

# tafamily

Run: `python3 .claude/skills/tafamily/scripts/tafamily.py [--json]`

## What it checks

- Every skill directory, roadmap item (`docs/ROADMAP.md`), open ADR and `chatbot/agents/managed/*.py` module belongs to a member in `docs/FAMILY.yaml`.
- Every open ADR (Status: design intent, pending or design constraint) has a roadmap item (`adr:` field) or a member `entries:` list; an ADR only on a member is a warning (not sequenced).
- Members with status `planned` or `idea` must have a roadmap item.
- Registry patterns and entry numbers must match something real (stale registry is an error).
- Kind and status come from a fixed list; names are unique.

## Output

Findings per item with severity `error` or `warn`, a summary line, and the coverage statement. Exit 1 on any `error`. Never edits files.

## Known limit

It checks that a mapping exists, not that it is the right one or that the sequencing is sound. Ideas that live only in memory or blog drafts are not seen. Patterns are shell-style globs; two members claiming one item is a warning.

Design: Entry 307 (FM-1). Reuses the roadmap and ADR parsers in `.claude/skills/recall/scripts/recall.py`. Extends the watch pattern of Entry 256.

## Fit check for anything new (Entry 314)

Before adding a member, skill, roadmap item or managed module: add it to `docs/FAMILY.yaml` with `needs:` and run `python3 .claude/skills/tafamily/scripts/tafamily.py`. Errors: dangling `needs`, silo, cycle, unowned item. `--graph` prints the Mermaid graph (`docs/FAMILY.mmd` is its saved copy; regenerate after registry edits).

Also: `--isolate NAME` prints what stops if a member or extension is taken out and what keeps running (Entry 315). Parts that are not their own member go under `extensions:` (fit dual | shortcut | best-effort); code ownership is the `code:` map, reported best-effort and never an error.

## Drift and soft needs (Entry 316)

- `tafamily.py --drift` compares the hand-written `code:` map with `docs/FAMILY.drift.json`. Lost, re-owned or vanished placements are errors; new files are info. After a deliberate change run `--drift --update` and commit the baseline.
- `soft: [..]` on a member marks needs that only degrade it. `--isolate` follows hard needs only and lists the degraded ones. Tag a need soft only when you can say what still works without it.

## Criteria tags (Entry 319)

Roadmap lines carry `| why: cap,adopt,innov,BL-n`. The checker errors on an unknown id and warns on an orphan (no tag, nothing waits on it). `python3 .claude/skills/recall/scripts/recall.py --rank` prints the ranked table and lists orphans. Tags are the author's call.
