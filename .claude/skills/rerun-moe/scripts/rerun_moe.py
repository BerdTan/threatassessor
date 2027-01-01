#!/usr/bin/env python3
"""
rerun-moe — Batch FULL_MOE expert review runner.

Submits expert review jobs to the REST API for all or selected corpus
architectures and polls each to completion.
"""

import argparse
import json
import os
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# ── Paths ────────────────────────────────────────────────────────────────────

ROOT = Path(__file__).resolve().parents[4]

import os
os.environ.setdefault("LANGFUSE_SKIP", "1")  # protect free-tier quota; override with LANGFUSE_SKIP=0

# Load .env before any harness imports so ${AGENT_MODEL_*} vars are in os.environ
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass
REPORT_DIR = ROOT / "report"

# Critic files written by the MoE orchestrator — set aside during a rerun so the
# orchestrator doesn't load cached results and skip LLM calls.
CRITIC_FILES_TO_CLEAR = [
    "04_architect_critique.json",
    "05_tester_critique.json",
    "06_red_team_critique.json",
    "06b_purple_team_critique.json",
    "06c_blackhat_critique.json",
    "07_moe_orchestrator.json",
    "07_orchestrator_report.json",
    "08_scrum_master.json",
]

# ── Terminal helpers ──────────────────────────────────────────────────────────

def _c(code, text): return f"\033[{code}m{text}\033[0m"
BOLD  = lambda t: _c("1", t)
RED   = lambda t: _c("31", t)
GRN   = lambda t: _c("32", t)
YLW   = lambda t: _c("33", t)
CYAN  = lambda t: _c("36", t)
DIM   = lambda t: _c("2", t)

# ── Config ────────────────────────────────────────────────────────────────────

AI_ARCH_TYPES = {"ai_system", "rag_system", "llm_agent", "agentic"}

# ── Arch discovery ────────────────────────────────────────────────────────────

def _all_archs() -> list:
    return sorted(p.name for p in REPORT_DIR.iterdir() if p.is_dir())

def _arch_type(arch: str) -> str:
    gt = REPORT_DIR / arch / "ground_truth.json"
    if not gt.exists():
        return "unknown"
    try:
        d = json.loads(gt.read_text())
        return d.get("metadata", {}).get("architecture_type", "unknown")
    except Exception:
        return "unknown"

def _ai_archs() -> list:
    return [a for a in _all_archs() if _arch_type(a) in AI_ARCH_TYPES]

# ── Runner ───────────────────────────────────────────────────────────────────

SET_ASIDE = ".before_rerun"  # copy of the report folder, until the new run succeeds
HELD = ".new_run"            # a run that fell short, until a person keeps or drops it
KEEP = "governance_signals_history.jsonl"  # the log stays, so a failed run is still recorded
OWN = shutil.ignore_patterns(SET_ASIDE + "*", HELD + "*")


def _snapshot(arch_dir: Path, name: str) -> None:
    """Copy the folder into itself. Only a complete copy gets the name that is read back."""
    partial = arch_dir / (name + ".partial")
    shutil.rmtree(partial, ignore_errors=True)
    shutil.copytree(arch_dir, partial, ignore=OWN)
    partial.rename(arch_dir / name)


def _overlay(arch_dir: Path, name: str) -> None:
    """Make the folder match a copy, log aside. Safe to repeat if killed."""
    for item in arch_dir.iterdir():
        if item.name == KEEP or item.name.startswith((SET_ASIDE, HELD)):
            continue
        shutil.rmtree(item) if item.is_dir() else item.unlink()
    log = (KEEP,) if (arch_dir / KEEP).exists() else ()
    shutil.copytree(arch_dir / name, arch_dir, ignore=shutil.ignore_patterns(*log), dirs_exist_ok=True)


def _discard(arch_dir: Path, name: str) -> None:
    """Drop a copy. Renamed first, so a half-deleted one is never read back."""
    gone = arch_dir / (name + ".gone")
    shutil.rmtree(gone, ignore_errors=True)
    (arch_dir / name).rename(gone)
    shutil.rmtree(gone)


def _restore(arch_dir: Path) -> None:
    """Put the folder back as it was, first holding any review the unfinished run paid for."""
    if not (arch_dir / SET_ASIDE).is_dir():
        return
    if not (arch_dir / HELD).exists() and any((arch_dir / f).exists() for f in CRITIC_FILES_TO_CLEAR):
        _snapshot(arch_dir, HELD)
    _overlay(arch_dir, SET_ASIDE)
    _discard(arch_dir, SET_ASIDE)


def _set_aside(arch_dir: Path) -> None:
    """Copy the folder, then remove the critic files so the orchestrator makes fresh LLM calls."""
    _snapshot(arch_dir, SET_ASIDE)
    for fname in CRITIC_FILES_TO_CLEAR:
        (arch_dir / fname).unlink(missing_ok=True)


def _decide(arch: str, keep_new: bool) -> str:
    """The person's choice on a held run: put it in place, or delete it."""
    arch_dir = REPORT_DIR / arch
    _restore(arch_dir)
    if not (arch_dir / HELD).is_dir():
        return f"{arch}: no held run"
    if keep_new:
        _overlay(arch_dir, HELD)
    _discard(arch_dir, HELD)
    return f"{arch}: " + ("held run is now the report" if keep_new else "held run deleted")


def _shortfall(arch_dir: Path) -> str:
    """Why the new run cannot replace the old reviews, or "" if it can."""
    needed = {f for f in CRITIC_FILES_TO_CLEAR if (arch_dir / SET_ASIDE / f).exists()}
    needed.add("07_moe_orchestrator.json")
    missing = sorted(f for f in needed if not (arch_dir / f).exists())
    if missing:
        return f"not written again: {', '.join(missing)}"
    combined = json.loads((arch_dir / "07_moe_orchestrator.json").read_text())
    failed = sorted(name for name, entry in (combined.get("expert_validations") or {}).items()
                    if (entry or {}).get("validation_status") == "ERROR")
    return f"critic(s) failed: {', '.join(failed)}" if failed else ""


def _run_one(arch: str, dry_run: bool = False, force: bool = True) -> dict:
    """Run FULL_MOE for one arch by calling the harness directly in-process.

    Uses ThreatAssessorHarness.run_typed() directly — same path as the
    streaming endpoint. Avoids the async job API which doesn't reliably
    flush critic files before reporting completion.
    """
    t0 = time.time()
    if dry_run:
        existing = sum(1 for f in CRITIC_FILES_TO_CLEAR if (REPORT_DIR / arch / f).exists())
        return {"arch": arch, "ok": True, "elapsed": 0, "dry_run": True, "would_clear": existing}
    try:
        sys.path.insert(0, str(ROOT))
        from chatbot.harness.controller import (
            ThreatAssessorHarness, PipelineRequest, ScenarioConfig
        )

        report_dir = REPORT_DIR / arch
        _restore(report_dir)  # a run that was killed left its copy behind
        if force and (report_dir / HELD).exists():
            return {"arch": arch, "ok": False, "elapsed": time.time() - t0,
                    "error": f"a held run awaits you: --keep-new or --drop-new --arch {arch}"}
        mmd_path = report_dir / "before.mmd"
        if not mmd_path.exists():
            mmd_path = report_dir / f"{arch}.mmd"
        if not mmd_path.exists():
            return {"arch": arch, "ok": False, "elapsed": time.time() - t0,
                    "error": "no .mmd file found in report dir"}

        ssp_profile = "low_risk_cloud"
        gt_path = report_dir / "ground_truth.json"
        if gt_path.exists():
            gt = json.loads(gt_path.read_text())
            ssp_profile = (gt.get("ssp_profile")
                           or gt.get("metadata", {}).get("ssp_profile")
                           or ssp_profile)

        request = PipelineRequest(
            architecture_path=str(mmd_path),
            report_dir=str(report_dir),
            ssp_profile=ssp_profile,
            enable_ssp=True,
            enable_moe=True,
            enable_scrum_master=True,
            critic_mode="parallel",
            architecture_name=arch,
        )

        ok, why = False, "harness returned failure"
        try:
            if force:
                _set_aside(report_dir)
            harness = ThreatAssessorHarness(scenario=ScenarioConfig.FULL_MOE)
            response = harness.run_typed(request)
            ok = bool(response and response.success)
            if ok and force:
                why = _shortfall(report_dir)
                ok = not why
        finally:  # also on Ctrl-C
            if force and ok:
                _discard(report_dir, SET_ASIDE)
            elif force:
                _restore(report_dir)
                if (report_dir / HELD).exists():
                    print(f"\n  {arch}: old report kept, new one held in {report_dir / HELD}\n"
                          f"  choose with --keep-new or --drop-new --arch {arch}")

        elapsed = time.time() - t0
        raw_conf = response.confidence if response else None
        # confidence is a 0-1 float from harness — display as percentage
        conf = round(float(raw_conf) * 100, 1) if raw_conf is not None and float(raw_conf) <= 1 else raw_conf
        return {"arch": arch, "ok": ok, "elapsed": elapsed, "confidence": conf,
                "error": None if ok else why}

    except Exception as exc:
        return {"arch": arch, "ok": False, "elapsed": time.time() - t0, "error": str(exc)}


# ── TATB summary ──────────────────────────────────────────────────────────────

def _tatb_summary(archs: list):
    tatb_script = ROOT / ".claude/skills/tatb-corpus/scripts/tatb-corpus.py"
    if not tatb_script.exists():
        print(DIM("  /tatb-corpus script not found — run manually to see corpus delta"))
        return
    import subprocess
    print(f"\n{BOLD('── TATB corpus summary (post-rerun) ─────────────────')}")
    r = subprocess.run(
        [sys.executable, str(tatb_script)],
        capture_output=True, text=True, timeout=120, cwd=str(ROOT),
    )
    if r.returncode == 0:
        # Print last 20 lines — the summary table
        lines = r.stdout.strip().splitlines()
        for line in lines[-20:]:
            print(line)
    else:
        print(YLW("  tatb-corpus failed — run /tatb-corpus manually"))


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Batch FULL_MOE rerun across corpus")
    parser.add_argument("--all",         action="store_true", help="Rerun all corpus archs")
    parser.add_argument("--ai-only",     action="store_true", help="Rerun AI/agentic archs only")
    parser.add_argument("--arch",        default=None, help="Comma-separated arch name(s)")
    parser.add_argument("--concurrency", type=int, default=1,
                        help="Concurrent jobs (default 1 — sequential)")
    parser.add_argument("--dry-run",     action="store_true", help="Show what would run, no API calls")
    parser.add_argument("--no-force",    action="store_true", help="Keep cached critic files (use orchestrator resume)")
    parser.add_argument("--tatb",        action="store_true", help="Run tatb-corpus after completion")
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--keep-new", action="store_true", help="Replace the report with the held run (needs --arch)")
    choice.add_argument("--drop-new", action="store_true", help="Delete the held run (needs --arch)")
    args = parser.parse_args()

    if args.keep_new or args.drop_new:
        if not args.arch:
            parser.error("--keep-new and --drop-new need --arch")
        for name in args.arch.split(","):
            print(_decide(name.strip(), args.keep_new))
        return

    # Resolve arch list
    if args.arch:
        archs = [a.strip() for a in args.arch.split(",") if a.strip()]
    elif args.ai_only:
        archs = _ai_archs()
        print(f"AI/agentic archs: {archs}")
    elif args.all:
        archs = _all_archs()
    else:
        print(BOLD("── Corpus overview ──────────────────────────────────"))
        all_a = _all_archs()
        ai_a  = _ai_archs()
        print(f"  Total archs : {len(all_a)}")
        print(f"  AI/agentic  : {len(ai_a)}")
        print(f"\n  Usage:")
        print(f"    {DIM('python3 rerun_moe.py --all')}")
        print(f"    {DIM('python3 rerun_moe.py --ai-only')}")
        print(f"    {DIM('python3 rerun_moe.py --arch 01_minimal_vulnerable,10_complex_enterprise')}")
        print(f"    {DIM('python3 rerun_moe.py --all --concurrency 3')}")
        print(f"    {DIM('python3 rerun_moe.py --dry-run --all')}")
        return

    if not archs:
        print(YLW("No architectures found."))
        return

    force = not args.no_force
    mode = "DRY RUN" if args.dry_run else f"FULL_MOE (concurrency={args.concurrency}, force={'yes' if force else 'no'})"
    print(f"\n{BOLD('── rerun-moe ─────────────────────────────────────────')}")
    print(f"  Mode    : {CYAN(mode)}")
    print(f"  Archs   : {len(archs)}")
    est = len(archs) * 90 / max(args.concurrency, 1)
    if not args.dry_run:
        print(f"  Est time: ~{int(est//60)}m {int(est%60)}s")
    print()

    results = []

    if args.concurrency == 1:
        # Sequential — shows live progress
        for i, arch in enumerate(archs, 1):
            prefix = f"  [{i:02d}/{len(archs):02d}]"
            print(f"{prefix} {arch:<40} ", end="", flush=True)
            r = _run_one(arch, dry_run=args.dry_run, force=force)
            if args.dry_run:
                print(DIM(f"(dry run — would replace {r.get('would_clear',0)} critic files)"))
            elif r["ok"]:
                conf_str = f"conf={r['confidence']:.1f}%" if r.get("confidence") else ""
                print(GRN(f"✓ {r['elapsed']:.0f}s {conf_str}"))
            else:
                print(RED(f"✗ {r.get('error', 'failed')}"))
            results.append(r)
    else:
        # Concurrent
        with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
            futures = {ex.submit(_run_one, arch, args.dry_run, force): arch for arch in archs}
            done = 0
            for fut in as_completed(futures):
                arch = futures[fut]
                r = fut.result()  # already has force baked in from the lambda below
                done += 1
                if r["ok"]:
                    conf_str = f"conf={r['confidence']:.1f}%" if r.get("confidence") else ""
                    print(f"  [{done:02d}/{len(archs):02d}] {GRN('✓')} {arch:<38} {r['elapsed']:.0f}s {conf_str}")
                else:
                    print(f"  [{done:02d}/{len(archs):02d}] {RED('✗')} {arch:<38} {r.get('error','failed')}")
                results.append(r)

    # Summary
    passed = [r for r in results if r["ok"]]
    failed = [r for r in results if not r["ok"]]
    total_time = sum(r["elapsed"] for r in results)

    print(f"\n{BOLD('── Summary ───────────────────────────────────────────')}")
    print(f"  {GRN(f'✓ {len(passed)} passed')}  {RED(f'✗ {len(failed)} failed')}  "
          f"total={total_time:.0f}s ({total_time/60:.1f}m)")

    if failed:
        print(f"\n{RED('Failed archs:')}")
        for r in failed:
            print(f"  {r['arch']}: {r.get('error', 'unknown')}")

    if args.tatb and not args.dry_run and passed:
        _tatb_summary([r["arch"] for r in passed])


if __name__ == "__main__":
    main()
