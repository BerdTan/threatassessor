"""
taclaw — ThreatAssessor CLI

Usage:
  ta analyze <path-or-url>
  ta gate --arch <name>
  ta export --arch <name>
  ta report --arch <name>
  ta enrich --arch <name> --component <label> --type <type> --id <id>
  ta archs
  ta status
  ta brain match --sig <signature> --type <arch-type>
  ta gym status
  ta gym start --targets <path> [--max-iterations N]
  ta gym stop
  ta tm run <path> [--model nemotron_super_vl|claude|gpt4o|ta_full_moe] [--out output.json] [--no-score]
  ta serve
  ta configure
"""

from __future__ import annotations

import json
import os
import sys
import time
import tomllib
from pathlib import Path
from typing import Optional

import httpx
import typer
from rich import print as rprint
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

app = typer.Typer(
    name="ta",
    help="ThreatAssessor CLI — secure-by-design threat intelligence at your fingertips.",
    no_args_is_help=True,
)
brain_app = typer.Typer(help="TA Brain query commands.")
app.add_typer(brain_app, name="brain")

gym_app = typer.Typer(help="TAgym autonomous assessment loop.")
app.add_typer(gym_app, name="gym")

tm_app = typer.Typer(help="TMAgent — spec-driven threat model generation.")
app.add_typer(tm_app, name="tm")

console = Console()

_CONFIG_FILE = Path.home() / ".config" / "taclaw" / "config.toml"


# ── config ────────────────────────────────────────────────────────────────────

def _load_config() -> dict:
    cfg: dict = {}
    if _CONFIG_FILE.exists():
        try:
            cfg = tomllib.loads(_CONFIG_FILE.read_text())
        except Exception:
            pass
    return cfg


def _get_base_url(cfg: dict) -> str:
    return (
        os.environ.get("TA_API_BASE_URL")
        or cfg.get("base_url")
        or "http://localhost:8000"
    )


def _get_api_key(cfg: dict) -> str:
    return (
        os.environ.get("TA_API_KEY")
        or os.environ.get("API_KEY")
        or cfg.get("api_key")
        or ""
    )


def _process_session() -> str:
    try:
        from chatbot.harness.caller_context import process_session
        return process_session()
    except Exception:  # standalone install without the server package
        import uuid
        return os.environ.get("TA_SESSION") or f"sess-{uuid.uuid4().hex[:12]}"


def _headers(cfg: dict) -> dict:
    return {
        "TM-API-KEY": _get_api_key(cfg),
        "Content-Type": "application/json",
        "TM-CALLER": os.environ.get("TA_CALLER", "taclaw-cli"),  # self-asserted
        "TM-SESSION": _process_session(),
    }


def _client(cfg: dict) -> httpx.Client:
    return httpx.Client(base_url=_get_base_url(cfg), headers=_headers(cfg), timeout=120)


def _err(msg: str) -> None:
    rprint(f"[bold red]Error:[/bold red] {msg}")
    raise typer.Exit(1)


# ── configure ─────────────────────────────────────────────────────────────────

@app.command()
def configure():
    """Interactively set TA API base URL and API key."""
    cfg = _load_config()
    base = typer.prompt("TA API base URL", default=cfg.get("base_url", "http://localhost:8000"))
    key  = typer.prompt("TA API key", default=cfg.get("api_key", ""), hide_input=True)
    _CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    _CONFIG_FILE.write_text(f'base_url = "{base}"\napi_key = "{key}"\n')
    rprint(f"[green]Config saved to {_CONFIG_FILE}[/green]")


# ── status ────────────────────────────────────────────────────────────────────

@app.command()
def status():
    """Check if the TA API is running."""
    cfg = _load_config()
    try:
        with _client(cfg) as c:
            r = c.get("/health", timeout=5)
        if r.status_code == 200:
            rprint(f"[green]✓ API running[/green] at {_get_base_url(cfg)}")
        else:
            rprint(f"[yellow]API responded {r.status_code}[/yellow]")
    except Exception as exc:
        rprint(f"[red]✗ API unreachable:[/red] {exc}")
        rprint("  Start with: [bold]./scripts/api/api_start.sh[/bold]")
        raise typer.Exit(1)


# ── archs ─────────────────────────────────────────────────────────────────────

@app.command()
def archs():
    """List all analyzed architectures."""
    cfg = _load_config()
    with _client(cfg) as c:
        r = c.get("/api/v1/reports")
    r.raise_for_status()
    data = r.json()
    architectures = data if isinstance(data, list) else data.get("architectures", [])

    table = Table("Name", "Analysed at", "SSP Profile", "Files")
    for arch in architectures:
        table.add_row(
            arch.get("name", ""),
            arch.get("analysed_at", "")[:19].replace("T", " "),
            arch.get("ssp_profile", ""),
            str(arch.get("report_count", "")),
        )
    console.print(table)


# ── gate ──────────────────────────────────────────────────────────────────────

@app.command()
def gate(
    arch: str = typer.Option(..., "--arch", "-a", help="Architecture name"),
    fail_on: str = typer.Option("BLOCK", "--fail-on", help="Exit 1 when gate is BLOCK or higher severity"),
):
    """
    Check the gate result for an existing analysis.

    Exit code 0 = PASS, 1 = BLOCK. Use in CI:

        ta gate --arch my_service && deploy.sh
    """
    cfg = _load_config()
    with _client(cfg) as c:
        r = c.get(f"/api/v1/reports/{arch}/export")
    if r.status_code == 404:
        _err(f"No analysis found for '{arch}'. Run: ta analyze <path>")
    r.raise_for_status()
    bundle = r.json()
    gate_result = bundle.get("gate", {}).get("result", "UNKNOWN")
    risk = bundle.get("gate", {}).get("risk_level", "")
    signals = bundle.get("gate", {}).get("blocking_signals", [])

    color = {"PASS": "green", "NOT ASSESSED": "yellow"}.get(gate_result, "red")
    rprint(f"[{color}]Gate: {gate_result}[/{color}]  Risk: {risk}  Arch: {arch}")
    for reason in bundle.get("gate", {}).get("not_assessed", []):
        rprint(f"[yellow]Not assessed: {reason}[/yellow]")
    if signals:
        rprint("Blocking signals:")
        for s in signals:
            rprint(f"  • {s}")
    warnings = bundle.get("gate", {}).get("warnings", [])
    if warnings:
        rprint("[yellow]Warnings (not blocking):[/yellow]")
        for w in warnings:
            rprint(f"  • {w}")

    if gate_result != "PASS":
        raise typer.Exit(1)


# ── report ────────────────────────────────────────────────────────────────────

@app.command()
def report(
    arch: str = typer.Option(..., "--arch", "-a", help="Architecture name"),
):
    """Pretty-print a threat assessment summary."""
    cfg = _load_config()
    with _client(cfg) as c:
        r = c.get(f"/api/v1/reports/{arch}/export")
    if r.status_code == 404:
        _err(f"No analysis found for '{arch}'. Run: ta analyze <path>")
    r.raise_for_status()
    bundle = r.json()

    gate_result = bundle.get("gate", {}).get("result", "?")
    risk = bundle.get("gate", {}).get("risk_level", "?")
    attack_paths = bundle.get("assessment", {}).get("attack_paths", [])
    tatb = bundle.get("tatb", {})
    gov = bundle.get("governance", {})

    color = {"PASS": "green", "NOT ASSESSED": "yellow"}.get(gate_result, "red")
    panel_text = (
        f"Gate: [{color}]{gate_result}[/{color}]   Risk: {risk}\n"
        f"AIVSS: {gov.get('aivss_composite', 'N/A')}   "
        f"TATB overall: {tatb.get('overall', 'N/A')}"
    )
    rprint(Panel(panel_text, title=f"[bold]{arch}[/bold]"))

    if attack_paths:
        table = Table("Criticality", "Entry", "Target", "Techniques")
        for ap in attack_paths[:10]:
            table.add_row(
                ap.get("criticality") or "?",
                ap.get("entry", "")[:30],
                ap.get("target", "")[:30],
                ", ".join(ap.get("techniques", [])[:3]),
            )
        console.print(table)


# ── export ────────────────────────────────────────────────────────────────────

@app.command()
def export(
    arch: str = typer.Option(..., "--arch", "-a", help="Architecture name"),
    fmt: str = typer.Option("json", "--format", "-f", help="json | md"),
    save: bool = typer.Option(False, "--save", help="Also write ta_export.json to report dir"),
):
    """Export full TA bundle (ta-export/1.0) as JSON or Markdown briefing."""
    cfg = _load_config()
    if fmt == "md":
        with _client(cfg) as c:
            r = c.get(f"/api/v1/reports/{arch}/briefing")
        if r.status_code == 404:
            _err(f"No analysis found for '{arch}'.")
        r.raise_for_status()
        rprint(r.text)
    else:
        with _client(cfg) as c:
            r = c.get(f"/api/v1/reports/{arch}/export", params={"save": str(save).lower()})
        if r.status_code == 404:
            _err(f"No analysis found for '{arch}'.")
        r.raise_for_status()
        print(json.dumps(r.json(), indent=2))


# ── enrich ────────────────────────────────────────────────────────────────────

@app.command()
def enrich(
    arch: str = typer.Option(..., "--arch", "-a"),
    component: str = typer.Option(..., "--component", "-c", help="Component label from your scanner"),
    finding_type: str = typer.Option("other", "--type", "-t", help="cve | technique | vulnerability | other"),
    finding_id: str = typer.Option("", "--id", "-i", help="Finding ID (CVE-XXXX, T1190, …)"),
    severity: str = typer.Option("", "--severity", "-s"),
):
    """Enrich a SAST/VAPT finding with TA threat context for a specific component."""
    cfg = _load_config()
    payload = {
        "arch_name": arch,
        "component": component,
        "finding": {"type": finding_type, "id": finding_id or component, "severity": severity or None},
    }
    with _client(cfg) as c:
        r = c.post("/api/v1/enrich", json=payload)
    if r.status_code == 404:
        _err(f"No analysis found for '{arch}'. Run: ta analyze <path>")
    r.raise_for_status()
    data = r.json()

    rprint(f"\n[bold]Component:[/bold] {component}")
    rprint(f"[bold]Found:[/bold] {data.get('component_found')}  "
           f"[bold]Gate:[/bold] {data.get('ta_export_gate', 'N/A')}")
    rprint(f"\n[bold]Narrative:[/bold] {data.get('risk_narrative', '')}")

    paths = data.get("attack_paths_touching", [])
    if paths:
        table = Table("Criticality", "Entry", "Target", "Techniques")
        for ap in paths[:5]:
            table.add_row(
                ap.get("criticality") or "?",
                ap.get("entry", "")[:30],
                ap.get("target", "")[:30],
                ", ".join(ap.get("techniques", [])[:3]),
            )
        console.print(table)

    controls = data.get("controls_recommended", [])
    if controls:
        rprint("\n[bold]Controls:[/bold]")
        for c in controls[:5]:
            rprint(f"  • {c}")


# ── analyze ───────────────────────────────────────────────────────────────────

@app.command()
def analyze(
    target: str = typer.Argument(help="File path, directory, or git URL"),
    arch_name: Optional[str] = typer.Option(None, "--name", "-n", help="Override architecture name"),
    ssp_profile: str = typer.Option("low_risk_cloud", "--ssp"),
    wait: bool = typer.Option(True, "--wait/--no-wait", help="Wait for completion (TAclaw jobs)"),
):
    """
    Analyze any architecture artifact.

    Single file (.tf, .yaml, .mmd, .md) → POST /api/v1/analyze/artifact (SSE stream).
    Directory or git URL → POST /api/v1/taclaw/run (async job), poll until done.
    """
    cfg = _load_config()
    path = Path(target)
    is_url = target.startswith(("https://", "http://", "git@"))

    if is_url or (path.exists() and path.is_dir()):
        # TAclaw mode
        target_type = "git_url" if is_url else "directory"
        payload = {
            "target": target,
            "target_type": target_type,
            "ssp_profile": ssp_profile,
        }
        if arch_name:
            payload["arch_name"] = arch_name

        with _client(cfg) as c:
            r = c.post("/api/v1/taclaw/run", json=payload)
        if r.status_code not in (200, 201, 202):
            _err(f"TAclaw submission failed ({r.status_code}): {r.text[:200]}")
        job = r.json()
        job_id = job["job_id"]
        effective_arch = job.get("arch_name", arch_name or path.stem)

        rprint(f"[cyan]TAclaw job queued[/cyan] — job_id: {job_id}")
        if not wait:
            rprint(f"Poll with: ta analyze --no-wait  OR  curl .../api/v1/taclaw/jobs/{job_id}")
            return

        # Poll
        with console.status("[bold cyan]TAclaw running...[/bold cyan]") as spinner:
            while True:
                time.sleep(5)
                with _client(cfg) as c:
                    r = c.get(f"/api/v1/taclaw/jobs/{job_id}")
                job_status = r.json()
                pct = job_status.get("progress", 0)
                msg = job_status.get("message", "")
                spinner.update(f"[bold cyan]{pct}%[/bold cyan] {msg}")
                if job_status.get("status") in ("completed", "failed"):
                    break

        if job_status.get("status") == "failed":
            _err(f"TAclaw failed: {job_status.get('error', 'unknown error')}")

        result = job_status.get("result", {})
        gate = result.get("gate", "?")
        color = "green" if gate == "PASS" else "red"
        rprint(f"\n[{color}]Gate: {gate}[/{color}]  Arch: {effective_arch}")
        rprint(f"Artifacts: {result.get('artifacts_found', '?')} found, "
               f"{result.get('graphs_merged', '?')} graphs merged → "
               f"{result.get('composite_nodes', '?')} nodes, {result.get('composite_edges', '?')} edges")
        rprint(f"Formats: {', '.join(result.get('source_formats', []))}")

    else:
        # Single file mode → POST /api/v1/analyze/artifact (SSE stream)
        if not path.exists():
            _err(f"File not found: {target}")

        effective_arch = arch_name or path.stem
        rprint(f"[cyan]Analyzing {path.name}[/cyan] as '{effective_arch}'...")

        files = {"artifact_file": (path.name, path.read_bytes())}
        data = {"ssp_profile": ssp_profile, "arch_name": effective_arch}

        # Stream SSE — consume until 'complete' event
        with httpx.Client(
            base_url=_get_base_url(cfg),
            headers={k: v for k, v in _headers(cfg).items() if k != "Content-Type"},
            timeout=180,
        ) as c:
            with c.stream("POST", "/api/v1/analyze/artifact", files=files, data=data) as resp:
                resp.raise_for_status()
                final_data = None
                for line in resp.iter_lines():
                    if line.startswith("event: complete"):
                        pass
                    elif line.startswith("data: ") and final_data is None:
                        # This may be the progress data; we want the 'complete' data
                        try:
                            parsed = json.loads(line[6:])
                            # complete event has 'confidence' or 'attack_paths'
                            if "confidence" in parsed or "attack_paths" in parsed:
                                final_data = parsed
                        except json.JSONDecodeError:
                            pass
                    elif line.startswith("data: ") and line[6:].strip().startswith("{"):
                        try:
                            parsed = json.loads(line[6:])
                            if "confidence" in parsed or "attack_paths" in parsed:
                                final_data = parsed
                        except json.JSONDecodeError:
                            pass

        if final_data:
            conf = final_data.get("confidence", final_data.get("confidence_breakdown", {}).get("final", "?"))
            aps = len(final_data.get("expected_attack_paths", []) or final_data.get("attack_paths", []))
            rprint(f"[green]Analysis complete[/green] — confidence: {conf}, attack paths: {aps}")
            rprint(f"View report: ta report --arch {effective_arch}")
        else:
            rprint(f"[yellow]Analysis submitted[/yellow] — view with: ta report --arch {effective_arch}")


# ── brain match ───────────────────────────────────────────────────────────────

@brain_app.command("query")
def brain_query(
    arch: Optional[str] = typer.Option(None, "--arch", "-a", help="Known corpus arch name (e.g. 22_generic_ai_nodes)"),
    sig: str = typer.Option("", "--sig", "-s", help="Topology signature override (comma-separated component labels)"),
    arch_type: str = typer.Option("", "--type", "-t", help="Architecture type hint (cloud, web_app, ai_system, iot, generic)"),
    feedback: Optional[str] = typer.Option(None, "--feedback", "-f", help="Record feedback: confirmed | wrong | partial"),
):
    """
    Query the TA Brain for predicted threats, controls, and DETECT rules.

    Examples:
      ta brain query --arch 22_generic_ai_nodes
      ta brain query --sig "api_gateway,lambda,rds" --type cloud
      ta brain query --arch my_repo --feedback confirmed
    """
    cfg = _load_config()
    payload = {
        "mode": "infer",
        "arch_name": arch or "",
        "topology_signature": sig,
        "arch_type": arch_type,
    }
    with _client(cfg) as c:
        r = c.post("/api/v1/brain/query", json=payload)
    r.raise_for_status()
    data = r.json()

    if not data.get("had_match"):
        reason = data.get("reason", "")
        msg = data.get("message", "No patterns matched.")
        rprint(f"[yellow]No match[/yellow] — {msg}")
        if reason == "arch_not_in_brain":
            rprint("[dim]Tip: run a TAclaw job on this repo first — it auto-ingests into Brain.[/dim]")
        raise typer.Exit(0)

    conf = data.get("confidence", 0.0)
    preds = data.get("predictions", {})
    evidence = data.get("evidence", {})
    conf_color = "green" if conf >= 0.7 else "yellow" if conf >= 0.4 else "red"

    console = Console()

    # Summary panel
    suspect_warn = " [red]⚠ suspect patterns — verify manually[/red]" if data.get("suspect_patterns") else ""
    console.print(Panel(
        f"Confidence: [{conf_color}]{conf*100:.0f}%[/{conf_color}]{suspect_warn}\n"
        f"Patterns: {', '.join(data.get('patterns_fired', []))}\n"
        f"AIVSS floor: {preds.get('aivss_floor', '—')}  mean: {preds.get('aivss_mean', '—')}\n"
        f"Source archs: {', '.join((evidence.get('source_archs') or [])[:5])}",
        title=f"Brain Infer — {arch or sig or 'query'}",
        border_style=conf_color,
    ))

    # Top techniques table
    tech_top = preds.get("technique_top", [])
    if tech_top:
        t = Table(title="Top Techniques", show_header=True, header_style="bold cyan", box=None)
        t.add_column("ID", style="cyan", no_wrap=True)
        t.add_column("Frequency", justify="right")
        for row in tech_top[:10]:
            t.add_row(row["id"], f"{row['frequency']*100:.0f}%")
        console.print(t)

    # DETECT rules
    rules = preds.get("detect_rules", [])
    if rules:
        console.print(f"\n[bold]DETECT rules likely to fire:[/bold] {', '.join(rules)}")

    # Missing controls
    controls = [c["control"] for c in preds.get("control_priorities", [])]
    if controls:
        console.print(f"[bold]Missing controls:[/bold] {', '.join(controls[:8])}")

    # Record feedback if requested
    if feedback:
        fb_payload = {"arch_name": arch or "", "topology_signature": sig, "arch_type": arch_type, "mode": "infer", "feedback": feedback}
        with _client(cfg) as c:
            fb_r = c.post("/api/v1/brain/feedback", json=fb_payload)
        if fb_r.is_success:
            rprint(f"\n[green]Feedback recorded:[/green] {feedback}")
        else:
            rprint(f"\n[red]Feedback failed:[/red] {fb_r.status_code}")


@brain_app.command("match")
def brain_match(
    sig: str = typer.Option("", "--sig", "-s", help="Topology signature (free text)"),
    arch_type: str = typer.Option("", "--type", "-t", help="Architecture type (cloud, web_app, ai_system, …)"),
    components: Optional[str] = typer.Option(None, "--components", "-c", help="Comma-separated component labels"),
):
    """Query the TA Brain for threat patterns matching a topology signature."""
    cfg = _load_config()
    payload = {
        "topology_signature": sig,
        "arch_type": arch_type,
        "component_labels": [c.strip() for c in (components or "").split(",") if c.strip()],
    }
    with _client(cfg) as c:
        r = c.post("/api/v1/brain/match", json=payload)
    r.raise_for_status()
    data = r.json()
    matched = data.get("matched_patterns", {})
    rprint(Panel(
        f"Match: [bold]{matched.get('had_match', False)}[/bold]   "
        f"Confidence: {matched.get('confidence', 'N/A')}\n"
        f"Techniques: {', '.join((matched.get('techniques') or [])[:5])}\n"
        f"AIVSS floor: {matched.get('aivss_floor', 'N/A')}",
        title="Brain Match",
    ))


# ── gym ───────────────────────────────────────────────────────────────────────

@gym_app.command("status")
def gym_status():
    """Show current TAgym session — per-arch iteration table and summary stats."""
    cfg = _load_config()
    r = _client(cfg).get(f"{_get_base_url(cfg)}/api/v1/gym/status", headers=_headers(cfg))
    r.raise_for_status()
    data = r.json()

    sess_status = data.get("status", "idle")
    if sess_status == "idle":
        rprint("[yellow]TAgym — no active session[/yellow]")
        raise typer.Exit()

    session_id = (data.get("session_id") or "")[:8]
    current = data.get("current_iteration", 0)
    max_iter = data.get("max_iterations", 0)
    gate_pass = data.get("gate_pass", 0)
    gate_block = data.get("gate_block", 0)
    mitigations_total = data.get("mitigations_total", 0)
    brier_snapshots = data.get("brier_snapshots", [])
    iterations = data.get("iterations", [])

    color = "cyan" if sess_status == "running" else "yellow"
    rprint(f"\n[bold]TAgym[/bold]  [dim]{session_id}[/dim]  ·  [{color}]{sess_status}[/{color}]  ·  {current}/{max_iter} iterations\n")

    tbl = Table(show_header=True, header_style="bold", box=None, pad_edge=False, min_width=72)
    tbl.add_column("#",       style="dim",   width=4)
    tbl.add_column("Arch",                   min_width=24)
    tbl.add_column("Gate",                   width=7)
    tbl.add_column("Mitigations",            width=13, justify="right")
    tbl.add_column("Brier",                  width=8,  justify="right")
    tbl.add_column("",                       width=14)

    for it in iterations:
        idx = it.get("iteration", 0)
        arch = it.get("arch_name") or it.get("target", "?")
        gate = it.get("gate", "")
        mits = it.get("mitigations", 0)
        brier = brier_snapshots[idx] if idx < len(brier_snapshots) else None
        prev  = brier_snapshots[idx - 1] if idx > 0 and (idx - 1) < len(brier_snapshots) else None

        gate_str = f"[green]{gate}[/green]" if gate == "PASS" else f"[red]{gate}[/red]" if gate == "BLOCK" else gate
        brier_str = f"{brier:.4f}" if brier is not None else "—"
        note = ""
        if gate == "BLOCK" and prev is not None and brier is not None and brier == prev:
            note = "[dim]← no change[/dim]"
        elif prev is not None and brier is not None:
            delta = brier - prev
            if delta < 0:
                note = f"[green]▼ {abs(delta):.4f}[/green]"
            elif delta > 0:
                note = f"[red]▲ {delta:.4f}[/red]"

        tbl.add_row(str(idx + 1), arch, gate_str, str(mits), brier_str, note)

    console.print(tbl)

    avg_mits = round(mitigations_total / current, 1) if current > 0 else 0
    brier_delta = ""
    if len(brier_snapshots) >= 2:
        d = brier_snapshots[-1] - brier_snapshots[0]
        sign = "−" if d < 0 else "+"
        brier_delta = f"   Brier Δ: {sign}{abs(d):.4f}"

    rprint(
        f"\n Pass: [green]{gate_pass}[/green]   Block: [red]{gate_block}[/red]"
        f"   Avg mitigations: {avg_mits}{brier_delta}\n"
    )


@gym_app.command("start")
def gym_start(
    targets: list[str] = typer.Option(..., "--target", "-t", help="Target path or git URL (repeat for multiple)."),
    target_type: str   = typer.Option("directory", "--type",           help="directory | git_url"),
    ssp_profile: str   = typer.Option("low_risk_cloud", "--ssp",       help="SSP profile name"),
    max_iterations: int = typer.Option(10, "--max-iterations", "-n",   help="Maximum iterations (1–200)"),
):
    """Start the TAgym autonomous assessment loop."""
    cfg = _load_config()
    payload = {
        "targets": targets,
        "target_type": target_type,
        "ssp_profile": ssp_profile,
        "max_iterations": max_iterations,
    }
    r = _client(cfg).post(
        f"{_get_base_url(cfg)}/api/v1/gym/start",
        headers=_headers(cfg),
        json=payload,
    )
    if r.status_code == 400:
        _err(r.json().get("detail", r.text))
    r.raise_for_status()
    data = r.json()
    sid = (data.get("session_id") or "")[:8]
    rprint(
        f"[green]TAgym started[/green]  session={sid}  "
        f"targets={len(targets)}  max_iterations={max_iterations}\n"
        f"Run [bold]ta gym status[/bold] to follow progress."
    )


@gym_app.command("stop")
def gym_stop():
    """Stop the running TAgym session."""
    cfg = _load_config()
    r = _client(cfg).post(f"{_get_base_url(cfg)}/api/v1/gym/stop", headers=_headers(cfg))
    r.raise_for_status()
    data = r.json()
    status = data.get("status", "")
    if status == "already_stopped":
        rprint("[yellow]TAgym — no running session to stop[/yellow]")
    else:
        sid = (data.get("session_id") or "")[:8]
        rprint(f"[green]TAgym stopped[/green]  session={sid}")


# ── tm ────────────────────────────────────────────────────────────────────────

@tm_app.command("run")
def tm_run(
    path: Path = typer.Argument(..., help="Architecture input file (.mmd, .tf, .txt, or prose .md)."),
    model: str = typer.Option("nemotron_super_vl", "--model", "-m", help="Model: nemotron_super_vl | claude | gpt4o | ta_full_moe | <openrouter-id>"),
    arch_id: Optional[str] = typer.Option(None, "--arch-id", help="Architecture identifier (defaults to filename stem)."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write TM JSON to this path."),
    no_score: bool = typer.Option(False, "--no-score", help="Skip tmbench-check scoring after generation."),
):
    """Generate a threatmodel/0.1 JSON from an architecture file using TMAgent."""
    if not path.exists():
        _err(f"File not found: {path}")

    arch_input = path.read_text(encoding="utf-8")
    aid = arch_id or path.stem

    try:
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root))

        # Load .env so provider API keys are available
        try:
            import dotenv
            dotenv.load_dotenv(root / ".env")
        except ImportError:
            pass

        from chatbot.agents.tmagent import TMAgent
    except ImportError as exc:
        _err(f"Cannot import TMAgent: {exc}")

    rprint(f"[bold]TMAgent[/bold]  arch={aid}  model={model}")
    agent = TMAgent(model=model, score_after=not no_score)
    result = agent.run(arch_input=arch_input, arch_id=aid)

    if result.error:
        _err(f"Generation failed: {result.error}")

    if out:
        out.write_text(result.to_json(), encoding="utf-8")
        rprint(f"[green]Written →[/green] {out}")
    else:
        rprint(result.to_json())

    if result.score is not None:
        tatb_str = "  ".join(f"{k}={v}" for k, v in (result.tatb or {}).items())
        status = "[green]PASS[/green]" if result.passed else "[red]FAIL[/red]"
        rprint(f"\n{status}  score={result.score}/13  {tatb_str}")


# ── serve ─────────────────────────────────────────────────────────────────────

@app.command()
def serve():
    """Start the TA API server (wraps ./scripts/api/api_start.sh)."""
    import subprocess
    script = Path("scripts/api/api_start.sh")
    if not script.exists():
        _err("api_start.sh not found. Are you in the ThreatAssessor project root?")
    subprocess.run(["bash", str(script)], check=True)


# ── main ──────────────────────────────────────────────────────────────────────

def main():
    app()


if __name__ == "__main__":
    main()
