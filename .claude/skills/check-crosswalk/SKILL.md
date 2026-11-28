---
name: check-crosswalk
description: Validate the IoPC to DETECT crosswalk (policies/watch/iopc_crosswalk.yaml) and say whether a review is due. Checks every DETECT and IoPC id exists and every value is legal, prints coverage and gaps, and reports "Review due" when the last check is older than review_every_days (30) or any row has no human review. --strict exits 2 when stale. Offline, no LLM. Use at session start when TAwatch matters, before citing coverage numbers, after adding or changing a DETECT rule, or when PromptIntel publishes a new taxonomy release.
allowed-tools: Bash(python3:*)
---

# check-crosswalk — is the crosswalk valid, and is a review due?

```bash
python3 scripts/validation/check_crosswalk.py            # validity + coverage + review-due, writes nothing
python3 scripts/validation/check_crosswalk.py --strict   # exit 2 when a review is due
```

Exit 0 valid, 1 invalid (bad id or illegal value), 2 review due (only with `--strict`).

**What a "review due" means:** a calendar clock (`review_every_days: 30` under `source`) plus a count of rows whose
status is not `reviewed`. It says someone should look again. It does not say the mapping is wrong, and it does not
check the taxonomy release: that needs the PromptIntel API key and a live fetch (`promptintel.version_drift()`), which
this skill does not run.

**When it fires, the review is the work:**
1. Read each affected row against what the DETECT rule actually checks, not against the rule's name.
2. Change, drop or add rows as needed. Reviewing has moved coverage before (27 to 26, Entry 267), so expect the numbers to change.
3. Record who signed off and when in the row's note; set `checked_at` in `source` (the clock counts from it).
4. Add a DECISIONS entry if coverage moved. Entries 279 (mechanism) and 267 (first review) are the worked examples.

**Limits:** it validates structure and age, not judgement. A `reviewed` row means a person signed off; what they
checked is not recorded. Counts of rules and techniques in prose elsewhere are not checked here.
