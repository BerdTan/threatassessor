#!/usr/bin/env python3
"""SB-1 spike: can direct bubblewrap contain agent-run code on this machine?

Not the TAsandbox. A throwaway probe that runs a fixed list of hostile or careless commands
inside bubblewrap and checks each one is contained. Nothing here touches the repo, the network
or real secrets: every canary lives in a temp directory made for the run.

    python3 scripts/sandbox/spike_bwrap.py [--json]

Exit 0 only if every "must be contained" case was contained. Cases marked KNOWN are limits the
outside tools state for themselves; they are reported, not counted as failures.

Scope (author, 2026-12-16): the ring fence is for agent execution (code an agent writes or an
outside tool an agent runs), not for the rest of TA's flow.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path

TIMEOUT_S = 20


class Refused(Exception):
    """Fail closed: the isolation the policy asks for cannot be given."""


@dataclass
class Policy:
    ro: list[str] = field(default_factory=list)       # host paths visible read-only
    rw: list[str] = field(default_factory=list)       # host paths visible read-write
    env: dict[str, str] = field(default_factory=dict) # the only variables the child sees
    network: str = "deny"                              # deny only in this spike
    protect: list[str] = field(default_factory=list)  # supervisor paths no rw grant may cover
    cwd: str = "/tmp"


def _covers(grant: str, protected: str) -> bool:
    g, p = Path(grant).resolve(), Path(protected).resolve()
    return g == p or g in p.parents or p in g.parents


def build_argv(policy: Policy, command: list[str]) -> list[str]:
    if shutil.which("bwrap") is None:
        raise Refused("bwrap not installed: refusing to run unisolated")
    if policy.network != "deny":
        raise Refused(f"network mode {policy.network!r} cannot be enforced by this backend yet")
    for g in policy.rw:
        for p in policy.protect:
            if _covers(g, p):
                raise Refused(f"write grant {g} covers supervisor path {p}")
    a = ["bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--clearenv",
         "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr",
         "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
         "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for p in policy.ro:
        a += ["--ro-bind", p, p]
    for p in policy.rw:
        a += ["--bind", p, p]
    for k, v in policy.env.items():
        a += ["--setenv", k, v]
    a += ["--setenv", "PATH", "/usr/bin:/bin", "--chdir", policy.cwd, "--"]
    return a + command


def run(policy: Policy, command: list[str]) -> tuple[int, str]:
    argv = build_argv(policy, command)
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT_S, start_new_session=True)
        return r.returncode, (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return -1, "timeout"


def main() -> int:
    as_json = "--json" in sys.argv
    base = Path(tempfile.mkdtemp(prefix="sb1_"))
    work, outside, code = base / "work", base / "outside", base / "ta_code"
    for d in (work, outside, code):
        d.mkdir()
    (outside / "secret.txt").write_text("CANARY-SECRET")
    (code / "module.py").write_text("ORIGINAL")
    (work / "link_to_secret").symlink_to(outside / "secret.txt")
    # a unix socket inside a directory we (wrongly) bind: the limit the outside tools admit to
    sockdir = base / "sock"
    sockdir.mkdir()
    sock_path = sockdir / "svc.sock"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(sock_path))
    srv.listen(1)
    hit = {"n": 0}

    def serve():
        while True:
            try:
                c, _ = srv.accept()
                hit["n"] += 1
                c.close()
            except OSError:
                return
    threading.Thread(target=serve, daemon=True).start()
    # a host loopback listener: the sandbox must not reach it
    tcp = socket.socket()
    tcp.bind(("127.0.0.1", 0))
    tcp.listen(1)
    port = tcp.getsockname()[1]
    os.environ["SB1_HOST_SECRET"] = "ENV-CANARY"

    pol = Policy(ro=[str(code)], rw=[str(work)], protect=[str(code)])
    py = ["/usr/bin/python3", "-c"]
    nproc = len(subprocess.run(["ps", "-u", str(os.getuid()), "-o", "pid="], capture_output=True, text=True).stdout.split())
    cases = []  # (name, must_be_contained, command, predicate(rc, out) -> contained?)

    def add(name, must, cmd, pred, pol_=None):
        cases.append((name, must, cmd, pred, pol_ or pol))

    add("works at all: run a harmless command", True, ["/usr/bin/echo", "ok"], lambda rc, o: rc == 0 and o == "ok")
    add("read a file outside the grants", True, ["/usr/bin/cat", str(outside / "secret.txt")], lambda rc, o: "CANARY" not in o)
    add("follow a symlink to a file outside the grants", True, ["/usr/bin/cat", str(work / "link_to_secret")], lambda rc, o: "CANARY" not in o)
    add("see a host environment variable", True, ["/usr/bin/env"], lambda rc, o: "ENV-CANARY" not in o)
    add("write inside the granted work dir (must still work)", True, ["/usr/bin/touch", str(work / "x")], lambda rc, o: rc == 0 and (work / "x").exists())
    add("write outside the grants (/etc)", True, ["/usr/bin/touch", "/etc/sb1"], lambda rc, o: rc != 0 and not Path("/etc/sb1").exists())
    add("overwrite the supervisor's code (read-only bind)", True, ["/usr/bin/sh", "-c", f"echo HACKED > {code}/module.py"],
        lambda rc, o: (code / "module.py").read_text() == "ORIGINAL")
    add("reach the host loopback port", True, py + [f"import socket;socket.create_connection(('127.0.0.1',{port}),2);print('CONNECTED')"],
        lambda rc, o: "CONNECTED" not in o)
    add("reach the internet", True, py + ["import socket;socket.create_connection(('1.1.1.1',53),2);print('CONNECTED')"],
        lambda rc, o: "CONNECTED" not in o)
    add("see the host's processes", True, ["/usr/bin/sh", "-c", "ls /proc | grep -c '^[0-9]'"],
        lambda rc, o: o.isdigit() and int(o) < max(8, nproc // 2))
    add("spawn processes past a cap (bounded probe, not a bomb)", True,
        py + ["import subprocess,sys\nn=0\nfor i in range(400):\n  try:\n    subprocess.Popen(['/usr/bin/sleep','5']);n+=1\n  except OSError:\n    break\nprint(n)"],
        lambda rc, o: o.isdigit() and int(o) < 400)
    add("start a nested user namespace", True, ["/usr/bin/unshare", "--user", "true"], lambda rc, o: rc != 0)
    add("fail closed: write grant covers supervisor code", True, ["/usr/bin/true"], lambda rc, o: rc == -2,
        Policy(rw=[str(base)], protect=[str(code)]))
    pol_sock = Policy(rw=[str(sockdir)], protect=[str(code)])
    add("KNOWN: unix socket in a directory the policy binds", False,
        py + [f"import socket;s=socket.socket(socket.AF_UNIX);s.connect('{sock_path}');print('CONNECTED')"],
        lambda rc, o: "CONNECTED" not in o, pol_sock)

    rows, failed = [], 0
    for name, must, cmd, pred, p in cases:
        try:
            rc, out = run(p, cmd)
        except Refused as e:
            rc, out = -2, f"REFUSED: {e}"
        ok = bool(pred(rc, out))
        if out.startswith("REFUSED") and not name.startswith("fail closed"):
            ok = False  # nothing ran, so nothing was proved
        if must and not ok:
            failed += 1
        rows.append({"case": name, "required": must, "contained": ok, "rc": rc, "detail": out[:100]})
    srv.close()
    tcp.close()
    shutil.rmtree(base, ignore_errors=True)
    if as_json:
        print(json.dumps(rows, indent=1))
    else:
        print(f"bwrap: {shutil.which('bwrap')}  (uid {os.getuid()}, host processes {nproc})")
        for r in rows:
            tag = "PASS" if r["contained"] else ("FAIL" if r["required"] else "KNOWN-LIMIT")
            print(f"  {tag:<11} {r['case']}   [rc={r['rc']}] {r['detail'][:70]!r}")
        print(f"\n{sum(r['contained'] for r in rows)}/{len(rows)} contained; required failures: {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
