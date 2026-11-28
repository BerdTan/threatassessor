---
name: check-ssp
description: Check whether chatbot/data/ssp (Singapore Government ICT&SS control catalog, profiles, name mappings) is current with info.standards.tech.gov.sg and internally consistent. Default is a one-page currency check plus local integrity (every id cited by control_name_mappings.json and ssp_profiles.json exists in the catalog). --diff scrapes to a scratch dir and reports added/removed controls, text edits, profile-level changes and dangling mapping ids; --apply installs the scrape. Use at session start when SSP matters, before relying on SSP citations, or when the site's "last updated" date moves. No LLM.
allowed-tools: Bash(.venv/bin/python:*)
---

# check-ssp — is our SSP copy current and consistent?

```bash
.venv/bin/python .claude/skills/check-ssp/scripts/check_ssp.py            # currency + integrity, writes nothing
.venv/bin/python .claude/skills/check-ssp/scripts/check_ssp.py --diff     # + scrape to scratch, show what changed
.venv/bin/python .claude/skills/check-ssp/scripts/check_ssp.py --apply    # + install (scraper overwrite guard still applies)
```

Exit 0 current and consistent, 1 stale or inconsistent, 2 scrape refused.

**Currency** compares the site's own "last updated on D Month YYYY" with `site_last_updated` in
`chatbot/data/ssp/ssp_meta.json`, written by `scripts/ingest/scrape_ssp_catalog.py`.

**After `--apply`:**
1. Any `!!` line naming retired ids in `control_name_mappings.json` is a judgement call: read the new
   titles and re-point by hand with a minimal diff (keep the file's formatting). Say in DECISIONS that it is unreviewed.
2. Add a DECISIONS entry (what upstream changed). Entry 268 is the worked example.
3. The catalog JSON files are gitignored; only the scraper and `control_name_mappings.json` are committed.

**Limits:** the site rejects the default python User-Agent but accepts a declared one; the scraper declares
itself (`ThreatAssessor-catalog-refresh/1.0`). Do not substitute a browser User-Agent: if the site starts
blocking the declared agent, stop and ask. The GovTechSG/tech-standards OSCAL repo is a stale snapshot
(2025-05) and not a substitute source.
