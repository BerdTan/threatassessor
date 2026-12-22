#!/usr/bin/env python3
"""LG-7 probe (Entry 329): plant a random fake canary in each leak channel and check that the guard catches it.

Everything runs in a temp sandbox; no real file is read for secrets or modified. The canaries are random strings.
--deep also checks the model-prompt and export channels with the real code (needs the repo venv: PYTHONPATH=. .venv/bin/python).
Prints a per-channel table; --out writes it as JSON.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("secret_scrub", ROOT / ".claude/skills/secret-scrub/scripts/secret_scrub.py")
ss = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ss)


def run_ss(args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        code = ss.main(args)
    return code, buf.getvalue()


def git(cwd, *a):
    subprocess.run(["git", "-c", "user.name=probe", "-c", "user.email=probe@example.invalid", *a], cwd=cwd, check=True, capture_output=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--deep", action="store_true", help="also probe the model-prompt and export channels with the repo code")
    ap.add_argument("--out", help="write the result table as JSON")
    ap.add_argument("--no-redact", action="store_true", help="switch the redaction layer off (TA_REDACT=0): reproduces the state before LG-4/LG-5")
    a = ap.parse_args(argv)

    if a.no_redact:
        os.environ["TA_REDACT"] = "0"
    rows = []

    def add(channel, guard, caught, note):
        rows.append({"channel": channel, "guard": guard, "canary": ("CAUGHT" if "none" not in guard else "CLEAN") if caught is True else ("LEAKS" if caught is False else "NOT PROBED"), "note": note})

    with tempfile.TemporaryDirectory(prefix="leakprobe-") as t:
        tmp = Path(t)
        home, proj = tmp / "home", tmp / "proj"
        (proj).mkdir(parents=True)
        canary = "canary" + secrets.token_hex(20)
        shape = "sk-or-v1-" + secrets.token_hex(24)
        env = proj / ".env"
        env.write_text(f"CANARY_API_KEY={canary}\n")

        real = ss.load_policy()
        sandbox_policy = dict(real)
        sandbox_policy["locations"] = [p for p in real.get("locations", []) if "{home}" in p or "{project}" in p]
        pol = tmp / "policy.yaml"
        pol.write_text(yaml.safe_dump(sandbox_policy))
        base = ["--policy", str(pol), "--env", str(env), "--home", str(home), "--project", str(proj)]

        plants = {
            "agent transcript": home / ".claude/projects/p/s.jsonl",
            "prompt history": home / ".claude/history.jsonl",
            "file-history snapshot": home / ".claude/file-history/s/abc@v1",
            "project log": proj / "logs/api.log",
            "blog draft": proj / "docs/blog/drafts/draft.md",
            "LinkedIn text": proj / "docs/blog/linkedin/post.txt",
        }
        for name, p in plants.items():
            p.parent.mkdir(parents=True, exist_ok=True)
            line = json.dumps({"text": f"note {canary} end"}) + "\n"
            p.write_text(line if p.suffix == ".jsonl" else f"some text {canary} more text\n")
        before = {n: (p.stat().st_size, p.stat().st_ino) for n, p in plants.items()}

        code, out = run_ss(base + ["--json"])
        found = {f["file"] for f in json.loads(out)["files"]} if out.strip().startswith("{") else set()
        applied_code, _ = run_ss(base + ["--apply"])
        for name, p in plants.items():
            hit = str(p) in found
            ok_patch = False
            if hit:
                data = p.read_bytes()
                ok_patch = (canary.encode() not in data and (p.stat().st_size, p.stat().st_ino) == before[name]
                            and (p.suffix != ".jsonl" or all(json.loads(l) for l in p.read_text().splitlines())))
            guard = "secret-scrub scan" + (" + in-place patch" if ok_patch else "")
            add(name, guard if hit else "none: location not in policy", hit,
                "found, patched in place, size and inode unchanged" if (hit and ok_patch) else ("found but patch failed" if hit else "the canary sits there and nothing looks"))

        absolute = [p for p in real.get("locations", []) if p.startswith("/")]
        import fnmatch
        scratch_ok = any(fnmatch.fnmatch("/tmp/claude-probe-xyz", p) for p in absolute)
        add("scratch dir /tmp/claude-*", "policy glob" if scratch_ok else "none", scratch_ok, "pattern match only (the real directory is not scanned in the probe)")

        # git channels
        git(proj, "init", "-q")
        staged = proj / "src_config.sh"
        staged.write_text(f"export KEY={canary}\n")
        git(proj, "add", "src_config.sh")
        sc, so = run_ss(["--staged", "--patterns", "--env", str(env), "--home", str(home), "--project", str(proj)])
        add("git staged diff", "pre-commit hook (--staged)", sc == 1 and "src_config.sh:1" in so, "commit would be blocked" if sc == 1 else "not blocked")
        git(proj, "commit", "-q", "-m", "x")
        tc, to = run_ss(["--also-tracked", "--no-default-locations", "--env", str(env), "--home", str(home), "--project", str(proj)])
        add("git tracked files", "--also-tracked (report only)", tc == 1 and "src_config.sh" in to, "reported" if tc == 1 else "not found")
        add("git history / public remote", "none (LG-2: pre-push guard, history scan)", None, "needs a real remote; not built")

        # a key shape that is not in any env file
        stray = proj / "notes.txt"
        stray.write_text(f"token {shape}\n")
        pc, po = run_ss(["--patterns", "--no-default-locations", "--path", str(stray), "--env", str(env), "--home", str(home), "--project", str(proj)])
        add("key not in .env (known shape)", "--patterns", pc == 1, "caught by shape" if pc == 1 else "missed")

        if a.deep:
            sys.path.insert(0, str(ROOT))
            os.environ["LANGFUSE_SKIP"] = "1"
            src = ROOT / "report" / "03_aws_3tier"
            if not (src / "ground_truth.json").exists():
                add("model prompt", "none (LG-4)", None, "report/03_aws_3tier missing; probe skipped")
                add("ta-export bundle", "none (LG-5)", None, "report/03_aws_3tier missing; probe skipped")
            else:
                rd = tmp / "rd"
                shutil.copytree(src, rd)
                gt = json.loads((rd / "ground_truth.json").read_text())
                fields = {}

                def plant(label, setter):
                    c = "canary" + secrets.token_hex(12)
                    setter(c)
                    fields[label] = c

                import re as _re
                mmd_src = (ROOT / "tests/data/architectures/03_aws_3tier.mmd").read_text()
                mc = "canary" + secrets.token_hex(12)
                mc2 = "canary" + secrets.token_hex(12)
                mmd_txt = mmd_src.replace("[App Server 1]", f"[App Server 1 {mc}]", 1).replace("[(RDS Database)]", f"[(RDS Database {mc2})]", 1)
                mmd_path = tmp / "probe_arch.mmd"
                mmd_path.write_text(mmd_txt)
                import requests as _rq
                _sent = []
                _real_post = _rq.post

                def _spy_post(url, *args, **kw):
                    body = json.dumps(kw.get("json"), default=str) if kw.get("json") is not None else str(kw.get("data") or "")
                    _sent.append((str(url).split("/")[2] if "//" in str(url) else str(url), body))
                    r = _rq.models.Response()
                    r.status_code = 503
                    r._content = b"{}"
                    return r

                _rq.post = _spy_post
                try:
                    from chatbot.modules.ground_truth_generator import generate_ground_truth
                    gt = generate_ground_truth(str(mmd_path), use_llm=False, enable_ssp=False, architecture_name="03_aws_3tier")
                    fields["mmd node label (App Server 1)"] = mc
                    fields["mmd node label (RDS Database)"] = mc2
                    gt_text = json.dumps(gt, default=str)
                    if mc not in gt_text:
                        add("analysis output (ground_truth.json)", "n/a", None, "canary dropped by the analysis: no positive control")
                    else:
                        out_f = proj / "report" / "probe_arch" / "ground_truth.json"
                        out_f.parent.mkdir(parents=True, exist_ok=True)
                        out_f.write_text(gt_text)
                        with env.open("a") as ef:
                            ef.write(f"CANARY2_API_KEY={mc}\n")
                        _, so2 = run_ss(base + ["--json"])
                        seen_by_scrub = str(out_f) in {f["file"] for f in json.loads(so2)["files"]}
                        add("analysis output (ground_truth.json)", "secret-scrub scan (report/ in policy)" if seen_by_scrub else "none: report/ not in policy", seen_by_scrub,
                            "the diagram label is copied into the analysis output; the scrub finds it there" if seen_by_scrub else "the diagram label is copied into the analysis output and nothing looks")
                except Exception as exc:
                    add("analysis output (ground_truth.json)", "none", None, f"generation failed in the probe: {type(exc).__name__}")
                plant("description", lambda c: gt.__setitem__("description", f"{gt.get('description') or ''} db password is {c}"))
                plant("rationale", lambda c: gt.__setitem__("rationale", f"{gt.get('rationale') or ''} token {c}"))
                nodes = (gt.get("metadata") or {}).get("parsed_nodes")
                if isinstance(nodes, list) and nodes and isinstance(nodes[0], dict):
                    plant("node label", lambda c: nodes[0].__setitem__("label", f"{nodes[0].get('label', 'n')} key={c}"))
                (rd / "ground_truth.json").write_text(json.dumps(gt))
                with env.open("a") as ef:
                    for _k, _c in fields.items():
                        ef.write(f"PROBE_{abs(hash(_k))}_API_KEY={_c}\n")
                from agentic import redact as _redact
                _redact.configure(env_files=[env])
                from agentic import llm_client as lc
                seen = []

                class _R:
                    content = ""
                    text = ""
                    tokens_used = prompt_tokens = completion_tokens = 0
                    cost_usd = latency_seconds = 0.0
                    model = "stub"
                    tool_calls = None
                    stop_reason = "end_turn"

                def fake(self, prompt=None, system_message=None, **kw):
                    seen.append((prompt or "") + (system_message or ""))
                    return _R()

                import litellm

                def _spy_llm(*aa, **kw):
                    seen.append(json.dumps(kw.get("messages"), default=str))
                    raise RuntimeError("probe stub: no network")

                async def _aspy_llm(*aa, **kw):
                    _spy_llm(*aa, **kw)

                litellm.completion = _spy_llm
                if hasattr(litellm, "acompletion"):
                    litellm.acompletion = _aspy_llm
                from chatbot.modules.agents.orchestrators.moe_orchestrator import MoEOrchestrator
                for critic in ("architect", "tester", "red_team"):
                    try:
                        MoEOrchestrator().run_targeted(report_dir=str(rd), critics_to_run=[critic], new_proposals_context={}, base_confidence=0.7)
                    except Exception:
                        pass
                _rq.post = _real_post
                hosts = sorted({h for h, _ in _sent})
                out_hit = sorted({h for h, b in _sent if any(c in b for c in fields.values())})
                add("outbound HTTP during analysis and critics", "none (LG-6)", False if out_hit else (True if _sent else None),
                    (f"a canary was in the request body sent to: {', '.join(out_hit)}" if out_hit else
                     (f"{len(_sent)} request(s) to {', '.join(hosts)}; no canary in any body" if _sent else "no outbound request seen; cannot tell")))
                from chatbot.modules.ta_exporter import build_export
                try:
                    bundle = json.dumps(build_export("probe", rd), default=str)
                except Exception as exc:
                    bundle = ""
                    add("ta-export bundle", "none (LG-5)", None, f"export failed in the probe: {type(exc).__name__}")
                red_on = os.environ.get("TA_REDACT", "1") != "0"
                names = {k: f"PROBE_{abs(hash(k))}_API_KEY" for k in fields}
                prompt_blob = "\n".join(seen)

                def verdict(blob, k):
                    c = fields[k]
                    marks = [f"[REDACTED:{names[k]}]"] + (["[REDACTED:CANARY2_API_KEY]"] if "App Server 1" in k else [])
                    if c in blob:
                        return False, "none (LG-4/LG-5)", "canary present"
                    if red_on and any(m in blob for m in marks):
                        return True, "redaction layer (agentic/redact.py)", "canary replaced by a marker before it left"
                    # positive control (Entry 330): "not seen" proves nothing unless a sibling canary DID reach this channel
                    live = any(fields[o] in blob or f"[REDACTED:{names[o]}]" in blob for o in fields if o != k)
                    if live:
                        return True, "none (LG-4/LG-5)", "canary not present; a sibling canary did reach this channel, so the path is live"
                    return None, "none (LG-4/LG-5)", "no canary reached this channel, so there is no positive control: not proven"

                for k in fields:
                    ok, guard, note = verdict(prompt_blob, k)
                    n = sum(1 for s in seen if fields[k] in s)
                    add(f"model prompt, canary in {k}", guard.replace("LG-4/LG-5", "LG-4"), ok,
                        (f"reached {n} of {len(seen)} prompts sent to the model" if not ok else f"{note}; {len(seen)} prompts checked"))
                    if bundle:
                        ok, guard, note = verdict(bundle, k)
                        add(f"ta-export, canary in {k}", guard.replace("LG-4/LG-5", "LG-5"), ok,
                            "present in the export bundle" if not ok else note)
                if not seen:
                    add("model prompt", "n/a", None, "no prompt captured: not probed")
        add("CI logs and telemetry (SIEM, Langfuse)", "none (LG-6)", None, "not probed in this version")

    w = max(len(r["channel"]) for r in rows)
    print(f"{'channel'.ljust(w)}  {'canary':10}  guard / note")
    for r in rows:
        print(f"{r['channel'].ljust(w)}  {r['canary']:10}  {r['guard']}  |  {r['note']}")
    counts = {k: sum(1 for r in rows if r["canary"] == k) for k in ("CAUGHT", "CLEAN", "LEAKS", "NOT PROBED")}
    print("summary:", counts)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"date": str(date.today()), "summary": counts, "rows": rows}, indent=2))
    return 1 if counts["LEAKS"] else 0   # CR-4: a leak fails the run


if __name__ == "__main__":
    sys.exit(main())
