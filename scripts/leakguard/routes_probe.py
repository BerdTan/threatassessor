#!/usr/bin/env python3
"""Route probe (CR-4, Entry 330): call the API's read routes in-process and see what leaves in the response body.

Two questions, answered by measurement and not by reading the code:
  1. CANARY: a random string typed into a diagram node label (in every report file of a temp copy of an architecture)
     must not come back in a response. Where it does, that route serves report text verbatim.
  2. LIVE SECRET: no response may contain any live secret value from .env (names reported, never values).
A route that never returned 200 is NOT PROBED. The run has a positive control: at least one route must return the
canary, otherwise the report directory was not the one the routes read and a "clean" proves nothing.
Skipped, by design: routes that spend tokens or change state (listed as SKIPPED, reviewed by code, not by call).

  routes_probe.py [--redact] [--out FILE]      --redact turns the response redaction on (default: off = measure the raw state)
Needs the repo venv: PYTHONPATH=. .venv/bin/python scripts/leakguard/routes_probe.py
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
_spec = importlib.util.spec_from_file_location("secret_scrub", ROOT / ".claude/skills/secret-scrub/scripts/secret_scrub.py")
ss = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ss)

ARCH = "probe_arch"
SKIP_PATH = re.compile(r"/(simulate|stream|run|run-sync|start|stop|generate-mmds|llm-check|ask|analyze|expert-review|reload|refresh|process|calibrate|decay|enrich-gaps|promote|reset|approve|reject)(/|$)")
SKIP_NOTE = "spends tokens, starts a job or changes state: reviewed by code, not called"


def fill(path: str) -> str:
    path = re.sub(r"\{n\}", "1", path)             # sm/{n}: a number
    path = re.sub(r"\{filename\}", "ground_truth.json", path)
    return re.sub(r"\{[^}]+\}", ARCH, path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--redact", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    os.environ["LANGFUSE_SKIP"] = "1"
    os.environ["TA_REDACT"] = "1" if a.redact else "0"   # default measures the raw state; --redact the guarded one
    policy = ss.load_policy()
    live = ss.collect_secrets(policy, [ROOT / ".env"], []) if (ROOT / ".env").exists() else []
    src = ROOT / "report" / "03_aws_3tier"
    if not (src / "ground_truth.json").exists():
        print("report/03_aws_3tier missing: nothing to probe with")
        return 2
    canary = "canary" + secrets.token_hex(12)
    with tempfile.TemporaryDirectory(prefix="routeprobe-") as t:
        rep = Path(t) / "report"
        shutil.copytree(src, rep / ARCH)
        n = 0
        for f in (rep / ARCH).rglob("*"):
            if f.is_file() and f.suffix in {".json", ".md", ".mmd", ".jsonl", ".txt"}:
                s = f.read_text(errors="ignore")
                if "RDS Database" in s:
                    f.write_text(s.replace("RDS Database", "RDS Database " + canary))
                    n += 1
        os.environ["API_KEY"] = "routeprobe-key"
        env = Path(t) / ".env"
        env.write_text(f"CANARY_API_KEY={canary}\n")
        from agentic import redact
        redact.configure(env_files=[env, ROOT / ".env"] if (ROOT / ".env").exists() else [env])
        from fastapi.testclient import TestClient
        from chatbot.api.app import create_app
        app = create_app()
        from chatbot.config import get_settings   # after create_app: it may (re)load the settings singleton
        get_settings().system.report_dir = str(rep)
        client = TestClient(app, raise_server_exceptions=False)
        H = {"TM-API-KEY": "routeprobe-key", "TM-CALLER": "route-probe"}
        spec = client.get("/openapi.json").json()
        rows = []
        for path, item in sorted(spec.get("paths", {}).items()):
            for method, op in item.items():
                if method.upper() not in {"GET", "POST"}:
                    continue
                module = ""
                for r in app.routes:
                    if getattr(r, "path", None) == path and method.upper() in (getattr(r, "methods", None) or set()):
                        module = getattr(r.endpoint, "__module__", "").replace(".", "/") + ".py"
                        break
                row = {"method": method.upper(), "path": path, "module": module}
                is_enrich = method.upper() == "POST" and path.endswith("/enrich")
                if (method.upper() != "GET" and not is_enrich) or SKIP_PATH.search(path):
                    rows.append({**row, "result": "SKIPPED", "note": SKIP_NOTE})
                    continue
                params = {}
                for p in op.get("parameters", []):
                    if p.get("in") == "query" and p.get("required"):
                        params[p["name"]] = "app server" if p["name"] in ("q", "query") else (ARCH if "arch" in p["name"] else "probe")
                box = {}

                def call():
                    try:
                        if is_enrich:
                            box["r"] = client.post(fill(path), headers=H, json={"arch_name": ARCH, "component": "RDS Database", "finding": {"type": "technique", "id": "T1190"}}, params=params)
                        else:
                            box["r"] = client.get(fill(path), headers=H, params=params)
                    except Exception as exc:
                        box["e"] = type(exc).__name__

                th = threading.Thread(target=call, daemon=True)
                th.start()
                th.join(25)
                if th.is_alive() or "r" not in box:
                    rows.append({**row, "result": "NOT PROBED", "note": "timeout or error: " + box.get("e", "timeout")})
                    continue
                r = box["r"]
                body = r.content
                if r.headers.get("content-type", "").startswith("application/zip"):
                    import io, zipfile   # a zip is compressed: "not found in the bytes" would prove nothing, so open it
                    with zipfile.ZipFile(io.BytesIO(body)) as zf:
                        body = b"\n".join(zf.read(n) for n in zf.namelist())
                if r.status_code != 200:
                    rows.append({**row, "result": "NOT PROBED", "note": f"HTTP {r.status_code}"})
                    continue
                names = sorted({lab for lab, v in live if v in body})
                if canary.encode() in body or names:
                    rows.append({**row, "result": "LEAKS", "note": ("canary in the response; " if canary.encode() in body else "") +
                                 ("live secret(s) in the response: " + ", ".join(names) if names else "")})
                elif b"[REDACTED:CANARY_API_KEY]" in body:
                    rows.append({**row, "result": "CAUGHT", "note": "canary replaced by a marker in the response"})
                else:
                    rows.append({**row, "result": "CLEAN", "note": f"{len(body)} bytes, no canary, no live secret"})
        control = any((r["result"] == "LEAKS" and "canary" in r["note"]) or r["result"] == "CAUGHT" for r in rows)
    w = max(len(r["method"] + " " + r["path"]) for r in rows)
    for r in rows:
        print(f"{(r['method'] + ' ' + r['path']).ljust(w)}  {r['result']:10} {r['note']}")
    counts = {k: sum(1 for r in rows if r["result"] == k) for k in ("LEAKS", "CAUGHT", "CLEAN", "NOT PROBED", "SKIPPED")}
    print("summary:", counts, "| canary files in sandbox:", n, "| control:", "live" if control else "NOT LIVE (no route returned the canary: clean rows prove nothing)")
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"summary": counts, "redact": a.redact, "control": control, "rows": rows}, indent=2))
    return 1 if counts["LEAKS"] else 0


if __name__ == "__main__":
    sys.exit(main())
