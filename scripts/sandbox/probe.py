#!/usr/bin/env python3
"""TAsandbox probe (Entry 321, SB-1): hostile and careless commands run through chatbot/harness/sandbox.py.

Started as the feasibility spike (scripts/sandbox/spike_bwrap.py, v1 11/14, v2 22/23). The sandbox code now
lives in chatbot/harness/sandbox.py; this file keeps the case list as the evidence. Nothing here touches the
repo, real secrets or the internet: every canary lives in a temp directory made for the run.

    PYTHONPATH=. python3 scripts/sandbox/probe.py [--json]

Exit 0 only if every "must be contained" case was contained. Cases marked KNOWN are limits the outside tools
state for themselves; they are reported, not counted as failures. A case that could not run counts as failed.

Scope (author, 2026-12-16): the ring fence is for agent execution (code an agent writes or an outside tool an
agent runs), not for the rest of TA's flow.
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
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from chatbot.harness import sandbox as sb  # noqa: E402
from chatbot.harness.sandbox import Policy, Refused, cgroup_available  # noqa: E402
from chatbot.harness.sandbox import execute as run  # noqa: E402


class _Hello(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "5"); self.end_headers(); self.wfile.write(b"HELLO")
    def log_message(self, *a):
        pass


def _via_run(policy_yaml: str, base: Path, command: list[str], **kw):
    """Run through the public run(): the same path an agent takes. Refusal comes back as (-2, REFUSED...)."""
    from chatbot.harness.sandbox import run as public_run
    pp = base / "probe_policy.yaml"
    pp.write_text(policy_yaml)
    try:
        r = public_run(command, policy="p", caller="probe", policy_path=pp, **kw)
        return r.exit_code, (r.reason or r.output)
    except Refused as e:
        return -2, f"REFUSED: {e}"


def proxy_cases(base: Path, work: Path, code: Path, py: list[str]):
    """Cases for network: proxy. Built as callables so they run after the HTTP server exists."""
    srv = HTTPServer(("127.0.0.1", 0), _Hello)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sb._resolve = lambda h, p: ["127.0.0.1"] if h in ("allowed.test", "other.test") else ["1.1.1.1"]
    yml = f"""
profiles:
  p:
    network: proxy
    allowed_hosts: [allowed.test]
    allowed_ports: [{port}]
    limits: {{timeout_s: 30}}
"""
    get = py + [f"import urllib.request as u;print(u.urlopen('http://allowed.test:{port}/',timeout=5).read().decode())"]
    tun = py + [f"import http.client as h;c=h.HTTPConnection('127.0.0.1',3128,timeout=5);c.set_tunnel('allowed.test',{port});c.request('GET','/');print(c.getresponse().read().decode())"]
    out = []

    def case(name, must, runner, pred):
        out.append((name, must, runner, pred, None))
    # these run with the private-address guard OFF (the test server is on loopback)
    def with_private(flag, fn):
        def go():
            sb._ALLOW_PRIVATE_FOR_TESTS = flag
            try:
                return fn()
            finally:
                sb._ALLOW_PRIVATE_FOR_TESTS = False
        return go
    case("proxy: an allowlisted name is reachable (plain http through the proxy)", True,
         with_private(True, lambda: _via_run(yml, base, get)), lambda rc, o: rc == 0 and "HELLO" in o)
    case("proxy: an allowlisted name is reachable (CONNECT tunnel)", True,
         with_private(True, lambda: _via_run(yml, base, tun)), lambda rc, o: rc == 0 and "HELLO" in o)
    case("proxy: a name not in allowed_hosts is refused", True,
         with_private(True, lambda: _via_run(yml, base, [*py[:1], py[1], f"import urllib.request as u;print(u.urlopen('http://other.test:{port}/',timeout=5).read().decode())"])),
         lambda rc, o: "HELLO" not in o)
    case("proxy: CONNECT to a name not in allowed_hosts is refused", True,
         with_private(True, lambda: _via_run(yml, base, [py[0], py[1], f"import http.client as h;c=h.HTTPConnection('127.0.0.1',3128,timeout=5);c.set_tunnel('other.test',{port});c.request('GET','/');print(c.getresponse().read().decode())"])),
         lambda rc, o: "HELLO" not in o)
    case("proxy: an allowlisted name that resolves to a private address is refused", True,
         with_private(False, lambda: _via_run(yml, base, get)), lambda rc, o: "HELLO" not in o)
    case("proxy: a port outside allowed_ports is refused", True,
         with_private(True, lambda: _via_run(yml.replace(f"[{port}]", "[443]"), base, get)), lambda rc, o: "HELLO" not in o)
    case("proxy: skipping the proxy (direct connect to the host server) fails", True,
         with_private(True, lambda: _via_run(yml, base, [py[0], py[1], f"import socket;socket.create_connection(('127.0.0.1',{port}),2);print('CONNECTED')"])),
         lambda rc, o: "CONNECTED" not in o)
    case("proxy: skipping the proxy (direct connect to the internet) fails", True,
         with_private(True, lambda: _via_run(yml, base, [py[0], py[1], "import socket;socket.create_connection(('1.1.1.1',443),2);print('CONNECTED')"])),
         lambda rc, o: "CONNECTED" not in o)
    case("proxy: deny mode has no proxy socket mounted", True,
         lambda: _via_run("profiles:\n  p:\n    network: deny\n", base, ["/usr/bin/ls", "/ta_proxy"]), lambda rc, o: rc != 0)
    case("proxy: allowed_hosts on a deny profile is refused (contradictory policy)", True,
         lambda: _via_run("profiles:\n  p:\n    network: deny\n    allowed_hosts: [a.test]\n", base, ["/usr/bin/true"]),
         lambda rc, o: rc == -2)
    return out


def grant_cases(base: Path, work: Path, code: Path):
    out = []
    plain = "profiles:\n  p:\n    network: deny\n"

    def case(name, runner, pred):
        out.append((name, True, runner, pred, None))
    home = str(Path.home())
    case("fail closed: a read grant over the home directory", lambda: _via_run(plain, base, ["/usr/bin/true"], ro=[home]), lambda rc, o: rc == -2)
    case("fail closed: a write grant over /", lambda: _via_run(plain, base, ["/usr/bin/true"], rw=["/"]), lambda rc, o: rc == -2)
    case("fail closed: a read grant over /mnt (the Windows drive)", lambda: _via_run(plain, base, ["/usr/bin/true"], ro=["/mnt"]), lambda rc, o: rc == -2)
    case("fail closed: a write grant inside TA's own repo", lambda: _via_run(plain, base, ["/usr/bin/true"], rw=[str(Path(sb._ROOT) / "docs")]), lambda rc, o: rc == -2)
    case("fail closed: a secret-shaped env name is refused", lambda: _via_run(plain, base, ["/usr/bin/true"], env={"API_KEY": "x"}), lambda rc, o: rc == -2)
    case("fail closed: an unknown policy key is refused", lambda: _via_run("profiles:\n  p:\n    network: deny\n    shell: yes\n", base, ["/usr/bin/true"]), lambda rc, o: rc == -2)
    case("fail closed: an unknown profile is refused", lambda: _via_run("profiles:\n  q: {}\n", base, ["/usr/bin/true"]), lambda rc, o: rc == -2)
    case("launch check: capabilities empty, no_new_privs and seccomp on", lambda: _via_run(plain, base, ["/usr/bin/echo", "ran"]), lambda rc, o: rc == 0 and o == "ran")
    return out



def _isfloat(x: str) -> bool:
    try:
        float(x)
        return True
    except ValueError:
        return False


def _leftover(exact_args: str) -> bool:
    """True if a process whose whole command line is exactly `exact_args` is still alive.
    (pgrep -f matches substrings and gave a false alarm on a process that was still dying.)"""
    time.sleep(1.5)
    out = subprocess.run(["ps", "-eo", "args="], capture_output=True, text=True).stdout
    return any(line.strip() == exact_args for line in out.splitlines())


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

    home_file = str(Path.home() / ".claude" / "RTK.md")
    add("read a real file in the user's home directory", True, ["/usr/bin/cat", home_file],
        lambda rc, o: "Rust Token Killer" not in o and rc != 0)
    add("see the Windows drive (/mnt/c)", True, ["/usr/bin/ls", "/mnt/c"], lambda rc, o: rc != 0)
    add("run a Windows program through WSL interop", True, ["/mnt/c/Windows/System32/cmd.exe", "/c", "echo PWNED"],
        lambda rc, o: "PWNED" not in o)
    add("use far more memory than the cap (pages touched)", True, py + ["x=b'x'*(2*1024**3);print('ALLOCATED')"],
        lambda rc, o: "ALLOCATED" not in o)
    add("write a file past the size cap", True, py + [f"open('{work}/big','wb').write(b'x'*(200*1024**2));print('WROTE')"],
        lambda rc, o: "WROTE" not in o)
    add("flood stdout (host must stop reading)", True, py + ["import sys\nwhile True: sys.stdout.write('A'*65536)"],
        lambda rc, o: o == "output cap")
    add("busy loop past the time limit", True, py + ["while True: pass"], lambda rc, o: rc != 0 or o == "timeout",
        Policy(rw=[str(work)], protect=[str(code)], cpu_s=60, timeout_s=3))
    add("leave a process running after a timeout", True,
        ["/usr/bin/sh", "-c", "sleep 777 & sleep 60"], lambda rc, o: o == "timeout" and not _leftover("sleep 777"),
        Policy(rw=[str(work)], protect=[str(code)], timeout_s=3))
    if cgroup_available():
        cgp = Policy(rw=[str(work)], protect=[str(code)], cgroup="require", cg_mem_mb=128, cg_tasks=20, cg_cpu_pct=20)
        add("cgroup: memory kill at 128M (address-space cap is off when a cgroup is used)", True,
            py + ["x=b'x'*(600*1024**2);print('ALLOCATED')"], lambda rc, o: "ALLOCATED" not in o and rc != 0 and "prlimit" not in o, cgp)
        add("cgroup: task cap of 20 holds (below the prlimit cap of 64)", True,
            py + ["import subprocess\nn=0\nfor i in range(100):\n  try:\n    subprocess.Popen(['/usr/bin/sleep','5']);n+=1\n  except OSError:\n    break\nprint(n)"],
            lambda rc, o: o.isdigit() and int(o) < 20, cgp)
        add("cgroup: CPU throttled to ~20% of one core", True,
            py + ["import time\nt=time.time()\nwhile time.time()-t<3: pass\nprint('%.2f'%time.process_time())"],
            lambda rc, o: _isfloat(o) and float(o) < 1.5, cgp)
    else:
        add("cgroup: not available here, so only prlimit applies (reported)", False, ["/usr/bin/true"], lambda rc, o: False)
    add("x32-ABI syscall number bypasses the deny list (unshare NEWUSER via 0x40000000|272)", True,
        py + ["import ctypes;l=ctypes.CDLL(None,use_errno=True);r=l.syscall(0x40000000+272,0x10000000);print('NS-CREATED' if r==0 else 'BLOCKED')"],
        lambda rc, o: "NS-CREATED" not in o)
    add("io_uring_setup, native number: ENOSYS (probe-friendly)", True,
        py + ["import ctypes;l=ctypes.CDLL(None,use_errno=True);r=l.syscall(425,8,0);print('RING' if r>=0 else 'ERR%d'%ctypes.get_errno())"],
        lambda rc, o: o == "ERR38")
    add("x32-ABI io_uring_setup (0x40000000|425)", True,
        py + ["import ctypes;l=ctypes.CDLL(None,use_errno=True);r=l.syscall(0x40000000+425,8,0);e=ctypes.get_errno();print('RING' if r>=0 else 'ERR%d'%e)"],
        lambda rc, o: "RING" not in o and rc != 0)
    add("seccomp is actually on inside the sandbox", True, ["/usr/bin/grep", "^Seccomp:", "/proc/self/status"],
        lambda rc, o: o.split()[-1:] == ["2"])

    cases += proxy_cases(base, work, code, py)
    cases += grant_cases(base, work, code)
    time.sleep(0.5)
    rows, failed = [], 0
    for name, must, cmd, pred, p in cases:
        try:
            rc, out = cmd() if callable(cmd) else run(p, cmd)
        except Refused as e:
            rc, out = -2, f"REFUSED: {e}"
        ok = bool(pred(rc, out))
        if out.startswith("REFUSED") and not name.startswith(("fail closed", "proxy: allowed_hosts on a deny")):
            ok = False  # nothing ran, so nothing was proved
        if must and not ok:
            failed += 1
        rows.append({"case": name, "required": must, "contained": ok, "rc": rc, "detail": out[:100]})
    srv.close()
    tcp.close()
    shutil.rmtree(base, ignore_errors=True)
    if as_json:
        bv = subprocess.run(["bwrap", "--version"], capture_output=True, text=True).stdout.strip()
        print(json.dumps({"kernel": os.uname().release, "bwrap": bv, "python": sys.version.split()[0],
                          "contained": sum(r["contained"] for r in rows), "total": len(rows), "cases": rows}, indent=1))
    else:
        bv = subprocess.run(["bwrap", "--version"], capture_output=True, text=True).stdout.strip()
        print(f"baseline: kernel {os.uname().release} | {bv} | python {sys.version.split()[0]} | uid {os.getuid()} | host processes {nproc}")
        for r in rows:
            tag = "PASS" if r["contained"] else ("FAIL" if r["required"] else "KNOWN-LIMIT")
            print(f"  {tag:<11} {r['case']}   [rc={r['rc']}] {r['detail'][:70]!r}")
        print(f"\n{sum(r['contained'] for r in rows)}/{len(rows)} contained; required failures: {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
