---
name: secret-scrub
description: Find and remove traces of live secrets (API keys, tokens) from places they must not stay - agent transcripts, prompt history, file-history snapshots, project logs, scratch dirs. Reads secret values from the .env at run time, never prints them, patches in place with same-length filler so live files are not rewritten. Dry run by default. Use after pasting a key into a chat, after a debugging session that echoed a key, or at the end of any session that touched credentials.
allowed-tools: Bash(python3:*)
---

# secret-scrub

Run (dry run, read-only):
`python3 .claude/skills/secret-scrub/scripts/secret_scrub.py`

Apply (needs the author's go-ahead; it edits files outside the repo):
`python3 .claude/skills/secret-scrub/scripts/secret_scrub.py --apply`

Pre-commit mode: `--staged --patterns` (used by `scripts/hooks/pre-commit`; install with `git config core.hooksPath scripts/hooks`).

Other flags: `--list-sources` (names and lengths only), `--patterns` (also match known key shapes such as sk-ant-, sk-or-v1-, hit_, AKIA), `--also-tracked` (report git-tracked files that hold a secret; never patched), `--path P` / `--no-default-locations`, `--json`.

## How it works
- Secret VALUES come from the env files in `policies/secret_scrub.yaml` (default: the project `.env`), by variable-name glob (`*_API_KEY`, `*_TOKEN`, ...). Values under 16 characters and placeholders are skipped so ordinary text is not shredded.
- Where it looks is the `locations` list in the same policy file. Improve coverage by editing that file, not the code.
- `--apply` overwrites each occurrence with `REDACTED_` filler of the same length, writing only those bytes: size and inode are unchanged, so a transcript another process is appending to keeps working. It then rescans and checks that `.jsonl` files still parse.
- The env files themselves are never patched. Matches are reported by variable name, never by value.

## Exit codes
0 clean or applied and verified; 1 traces found (dry run) or a tracked file holds a secret; 2 config error; 3 verification failed.

## Limits (state them, do not hide them)
- It cannot reach copies off this machine (uploads, other devices, the model provider's logs) or git history. Rotating the key is the real fix.
- A live transcript picks up new copies whenever a key is typed or echoed again, so run it last, and again at the end of the session.
- It only knows keys in the env files, plus the shapes in `patterns` when `--patterns` is used.

## Improving it
Add a location or pattern to `policies/secret_scrub.yaml`, add a case to `tests/unit/test_secret_scrub.py`, run the tests. Roadmap items LG-1 to LG-7 (family member TAleakguard) list the known gaps and the other leak channels.
