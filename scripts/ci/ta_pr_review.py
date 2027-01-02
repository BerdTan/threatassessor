#!/usr/bin/env python3
"""
ta_pr_review.py — ThreatAssessor GitHub Actions PR reviewer.

For each changed .mmd file in the PR:
  1. POST /api/v1/governance/check  — 50ms screen, no LLM
  2. POST /api/v1/analyze-stream    — full deterministic analysis (~30s)
  3. GET  /api/v1/reports/{arch}/export — fetch gate.result + findings
  4. Post a Markdown review comment on the PR

Exits 1 if any architecture is BLOCK (fails the check).

Required env vars:
  TA_API_URL   — e.g. http://localhost:8000
  TA_API_KEY   — matches API_KEY in .env
  GITHUB_TOKEN — provided automatically by Actions
  PR_NUMBER    — github.event.pull_request.number
  REPO         — github.repository (owner/repo)
  BASE_REF     — github.event.pull_request.base.ref
"""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import requests

# ── Config ────────────────────────────────────────────────────────────────────

API_URL   = os.environ.get("TA_API_URL", "http://localhost:8000").rstrip("/")
API_KEY   = os.environ.get("TA_API_KEY", "")
GH_TOKEN  = os.environ.get("GITHUB_TOKEN", "")
PR_NUMBER = os.environ.get("PR_NUMBER", "")
REPO      = os.environ.get("REPO", "")
BASE_REF  = os.environ.get("BASE_REF", "main")

API_HEADERS = {"TM-API-KEY": API_KEY}
GH_HEADERS  = {
    "Authorization": f"Bearer {GH_TOKEN}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}

ANALYSIS_TIMEOUT = 120  # seconds to wait for analyze-stream to complete
RATE_WAIT = 61          # analyze-stream is limited per minute
RATE_RETRIES = 3

# Only these two words mean the diagram was reviewed.
VERDICTS = ("PASS", "BLOCK")
NOT_ASSESSED = "NOT ASSESSED"
SKIPPED = "SKIPPED"

# Mermaid files in this repo that draw TA's own working, not a system to threat-model.
NOT_ARCHITECTURES = (".claude/", "docs/FAMILY.mmd")

# Reviewed when the review itself changes, so a broken review cannot stay hidden.
CANARY = "tests/data/architectures/02_minimal_defended.mmd"
REPO_ROOT = Path(__file__).resolve().parents[2]


def is_architecture(path: Path) -> bool:
    full = Path(path).resolve()
    if not full.is_relative_to(REPO_ROOT):
        return True
    rel = full.relative_to(REPO_ROOT).as_posix()
    return not any(rel.startswith(n) if n.endswith("/") else rel == n for n in NOT_ARCHITECTURES)


# ── Step 1: find changed .mmd files ──────────────────────────────────────────

def get_changed_mmds(arch_paths: list[str] | None = None) -> list[Path]:
    # Explicit arch_paths (from --arch CLI arg) override git diff discovery
    if arch_paths:
        repo_root = Path(__file__).resolve().parents[2]
        safe = []
        for f in arch_paths:
            p = Path(f).resolve()
            if not str(p).startswith(str(repo_root)):
                print(f"  BLOCKED: {p} is outside repo boundary — skipped")
                continue
            if not p.suffix == ".mmd":
                print(f"  BLOCKED: {p} is not a .mmd file — skipped")
                continue
            safe.append(p)
        return safe
    try:
        result = subprocess.run(
            ["git", "diff", f"origin/{BASE_REF}...HEAD", "--name-only", "--diff-filter=ACM"],
            capture_output=True, text=True, check=True,
        )
        changed = result.stdout.splitlines()
        files = [Path(f) for f in changed if f.endswith(".mmd")]
        if not files and any(f.startswith(("scripts/ci/", ".github/workflows/ta-review")) for f in changed):
            return [Path(CANARY)]
        return files
    except subprocess.CalledProcessError as e:
        raise SystemExit(f"git diff failed, nothing was reviewed: {e.stderr}")


# ── Step 2: governance_check ──────────────────────────────────────────────────

def governance_check(mmd_text: str, arch_name: str) -> dict:
    resp = requests.post(
        f"{API_URL}/api/v1/governance/check",
        json={"mmd_content": mmd_text, "arch_name": arch_name},
        headers=API_HEADERS,
        timeout=15,
    )
    # 400 means CRITICAL block — body still has signals
    if resp.status_code in (200, 400):
        return resp.json()
    resp.raise_for_status()


# ── Step 3: full analysis via analyze-stream (mmd_text path) ─────────────────

def run_analysis(mmd_text: str, arch_name: str) -> dict | None:
    """Stream the SSE analysis and return the 'complete' event data."""
    for attempt in range(RATE_RETRIES + 1):
        resp = requests.post(
            f"{API_URL}/api/v1/analyze-stream",
            data={
                "mmd_text": mmd_text,
                "mmd_name": arch_name,
                "include_validation": "true",
                "ssp_profile": "low_risk_cloud",
                "enable_ssp": "true",
            },
            headers={**API_HEADERS, "Accept": "text/event-stream"},
            stream=True,
            timeout=ANALYSIS_TIMEOUT,
        )
        if resp.status_code != 429 or attempt == RATE_RETRIES:
            break
        print(f"rate limited, waiting {RATE_WAIT}s...", end=" ", flush=True)
        time.sleep(RATE_WAIT)
    if not resp.ok:
        print(f"  analyze-stream error {resp.status_code}: {resp.text[:200]}")
        return {"error": {"detail": f"server answered {resp.status_code}"}}

    # Parse SSE stream manually — no sseclient dependency needed
    current_event = None
    deadline = time.time() + ANALYSIS_TIMEOUT
    for raw_line in resp.iter_lines(decode_unicode=True):
        if time.time() > deadline:
            print("  Analysis timed out")
            return None
        if raw_line.startswith("event:"):
            current_event = raw_line[6:].strip()
        elif raw_line.startswith("data:"):
            data_str = raw_line[5:].strip()
            if current_event == "complete":
                try:
                    return json.loads(data_str)
                except json.JSONDecodeError:
                    return None
            if current_event == "error":
                print(f"  Analysis error: {data_str}")
                try:
                    return {"error": json.loads(data_str)}
                except json.JSONDecodeError:
                    return {"error": {"detail": data_str}}
    return None


# ── Step 4: fetch export bundle ───────────────────────────────────────────────

def fetch_export(arch_name: str) -> dict | None:
    resp = requests.get(
        f"{API_URL}/api/v1/reports/{requests.utils.quote(arch_name, safe='')}/export",
        headers=API_HEADERS,
        timeout=30,
    )
    if resp.ok:
        return resp.json()
    return None


# ── Step 5: format PR comment ─────────────────────────────────────────────────

def _gate_emoji(result: str) -> str:
    return {"PASS": "✅ PASS", "BLOCK": "🚫 BLOCK", SKIPPED: "➖ SKIPPED"}.get(result, "⚠️ NOT ASSESSED")


def _severity_emoji(sev: str) -> str:
    return {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(sev.upper(), "⚪")


def build_comment(results: list[dict]) -> str:
    lines = ["## ThreatAssessor Architecture Review\n"]

    # Summary table
    lines.append("| File | Risk Score | Gate | Top Signal |")
    lines.append("|---|---|---|---|")
    for r in results:
        gate = r.get("gate_result", "UNKNOWN")
        score = r.get("risk_score")
        score_str = f"{score}/100" if isinstance(score, (int, float)) else "—"
        top = r.get("reason") or r.get("top_signal", "—")
        lines.append(f"| `{r['file']}` | {score_str} | {_gate_emoji(gate)} | {top} |")

    # Blocking detail sections
    for r in results:
        if r.get("gate_result") == "BLOCK" or r.get("gov_blocked"):
            lines.append(f"\n### `{r['file']}` — Blocking findings")
            for sig in r.get("blocking_signals", []):
                lines.append(f"- **{sig}**")
            for rule in r.get("critical_rules", []):
                lines.append(f"- `{rule['rule_id']}` {_severity_emoji(rule.get('severity',''))} {rule.get('description', '')}")

        # Top attack paths (collapsible)
        paths = r.get("top_paths", [])
        if paths:
            lines.append(f"\n<details><summary><code>{r['file']}</code> — top attack paths</summary>\n")
            for p in paths[:3]:
                lines.append(f"- **{p.get('criticality_tier') or p.get('id', '?')}** · {p.get('entry', '?')} → {p.get('target', '?')}")
                ttps = ", ".join(p.get("techniques", [])[:4])
                if ttps:
                    lines.append(f"  - TTPs: `{ttps}`")
            lines.append("\n</details>")

    lines.append("\n---")
    lines.append("*Reviewed by [ThreatAssessor](https://github.com/BerdTan/threatassessor)*")
    return "\n".join(lines)


# ── Step 6: post GitHub review ────────────────────────────────────────────────

def post_github_review(body: str, blocked: bool):
    if not (GH_TOKEN and PR_NUMBER and REPO):
        print("GitHub env vars not set — printing comment to stdout:\n")
        print(body)
        return

    event = "REQUEST_CHANGES" if blocked else "COMMENT"
    resp = requests.post(
        f"https://api.github.com/repos/{REPO}/pulls/{PR_NUMBER}/reviews",
        headers=GH_HEADERS,
        json={"body": body, "event": event},
        timeout=15,
    )
    if resp.ok:
        print(f"Posted GitHub review (event={event})")
    else:
        print(f"Failed to post review: {resp.status_code} {resp.text[:200]}")


# ── Main ──────────────────────────────────────────────────────────────────────

def _not_assessed(result: dict, reason: str) -> dict:
    print(f"  NOT ASSESSED: {reason}")
    result.update(gate_result=NOT_ASSESSED, reason=reason, risk_score=None)
    return result


def review_one(mmd_path: Path) -> dict:
    """One diagram's verdict. PASS only when the screen, the analysis and the gate all answered."""
    arch_name = mmd_path.stem  # filename without .mmd
    result = {"file": str(mmd_path), "arch_name": arch_name}

    if not is_architecture(mmd_path):
        result.update(gate_result=SKIPPED, reason="not an architecture diagram")
        return result

    mmd_text = mmd_path.read_text(encoding="utf-8")

    # Step 2: governance screen
    print("  governance_check...", end=" ", flush=True)
    screen_error = None
    try:
        gov = governance_check(mmd_text, arch_name)
        result["gov_blocked"] = gov.get("blocked", False)
        result["critical_rules"] = [
            f for f in gov.get("findings", [])
            if f.get("unmapped", {}).get("severity") in ("CRITICAL", "HIGH")
        ]
        result["top_signal"] = gov.get("fired_rules", ["—"])[0] if gov.get("fired_rules") else "—"
        print(f"{'BLOCKED' if result['gov_blocked'] else 'ok'} | fired={gov.get('fired_rules', [])}")
    except Exception as e:
        screen_error = str(e)
        print(f"error: {e}")

    if result.get("gov_blocked") and result.get("critical_rules"):
        print("  Skipping full analysis — CRITICAL block from governance")
        result["gate_result"] = "BLOCK"
        result["blocking_signals"] = [
            f"{r.get('unmapped',{}).get('rule_id','?')} CRITICAL" for r in result["critical_rules"]
        ]
        return result

    # Step 3: full analysis
    print("  analyze-stream...", end=" ", flush=True)
    analysis = run_analysis(mmd_text, arch_name)
    if analysis and "error" in analysis:
        detail = str(analysis["error"].get("detail", ""))
        if analysis["error"].get("message") == "Analysis blocked":
            result.update(gate_result="BLOCK", blocking_signals=[detail], reason=detail)
            return result
        return _not_assessed(result, f"analysis error: {detail[:120]}")
    if not analysis:
        return _not_assessed(result, "analysis did not finish")

    gt = (analysis.get("data") or {}).get("analysis") or {}
    paths = gt.get("expected_attack_paths", [])
    result["top_paths"] = paths[:3]  # the engine's own order
    if paths and result.get("top_signal") == "—":
        result["top_signal"] = f"{paths[0].get('entry', '?')} → {paths[0].get('target', '?')}"

    # Step 4: the gate. The server may have saved the report under a suffixed name.
    print("  export...", end=" ", flush=True)
    export = fetch_export(analysis.get("architecture_name") or arch_name)
    if not export:
        return _not_assessed(result, "no gate verdict: export unavailable")
    if not export.get("architecture", {}).get("node_count"):
        return _not_assessed(result, "no components could be read from the diagram")
    if not paths:
        return _not_assessed(result, "the analysis found no attack paths")
    if screen_error:
        return _not_assessed(result, "the governance screen did not run")

    gate = export.get("gate", {})
    if gate.get("result") == NOT_ASSESSED:
        return _not_assessed(result, "; ".join(gate.get("not_assessed") or []) or "the gate did not assess it")
    if gate.get("result") not in VERDICTS:
        return _not_assessed(result, f"unknown gate result: {gate.get('result')!r}")
    result["gate_result"] = gate["result"]
    result["blocking_signals"] = gate.get("blocking_signals", [])
    result["risk_score"] = gt.get("expected_risk_score")
    print(f"gate={result['gate_result']} risk={result['risk_score']}")
    return result


def main(arch_paths: list[str] | None = None) -> int:
    changed = get_changed_mmds(arch_paths)
    if not changed:
        print("No .mmd files changed — skipping TA review")
        return 0

    print(f"Changed .mmd files: {[str(f) for f in changed]}")
    results = []
    for mmd_path in changed:
        print(f"\n── {mmd_path} ──")
        if not mmd_path.exists():
            print("  File deleted — skipping")
            continue
        results.append(review_one(mmd_path))

    blocked = any(r["gate_result"] == "BLOCK" for r in results)
    unassessed = any(r["gate_result"] == NOT_ASSESSED for r in results)

    # Step 5+6: comment and review
    post_github_review(build_comment(results), blocked)

    return 1 if blocked or unassessed else 0


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="ThreatAssessor PR reviewer")
    parser.add_argument("--arch", nargs="+", metavar="FILE",
                        help="Explicit .mmd file(s) to review (overrides git diff discovery)")
    args = parser.parse_args()
    sys.exit(main(arch_paths=args.arch))
