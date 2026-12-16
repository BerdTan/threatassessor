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
import platform
import selectors
import signal
import time
import shutil
import struct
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
    nproc: int = 64          # processes inside the sandbox (counted per user namespace)
    mem_mb: int = 1024       # address space
    cpu_s: int = 15          # CPU seconds
    fsize_mb: int = 50       # largest file it may write
    nofile: int = 256
    seccomp: bool = True
    cgroup: str = "auto"     # "require" = refuse without cgroup v2; "auto" = use it if present; "off"
    cg_mem_mb: int = 512     # real memory (RSS + page cache charged), swap off; cgroup only
    cg_tasks: int = 64       # processes and threads in the group; cgroup only
    cg_cpu_pct: int = 100    # share of one CPU; cgroup only
    max_output_mb: int = 1   # the host reads at most this much; then the run is killed
    timeout_s: int = TIMEOUT_S



# ---- seccomp: a small hand-built classic-BPF filter (x86-64 only) -------------------------
# Software isolation only: no hardware assist (no VM, no hypervisor). Same family of limits as
# MXC's Bubblewrap backend: nested user namespaces, io_uring and odd socket families are denied.
AUDIT_ARCH_X86_64 = 0xC000003E
RET_ALLOW, RET_KILL = 0x7FFF0000, 0x80000000
RET_EPERM, RET_ENOSYS = 0x00050000 | 1, 0x00050000 | 38
CLONE_NEWUSER = 0x10000000
_IO_URING = (425, 426, 427)   # ENOSYS, as MXC does, so libraries that probe for it fall back cleanly
_DENY_EPERM = {"userfaultfd": 323,
               "bpf": 321, "perf_event_open": 298, "keyctl": 250, "add_key": 248, "request_key": 249,
               "ptrace": 101, "kexec_load": 246, "init_module": 175, "finit_module": 313, "delete_module": 176,
               "mount": 165, "umount2": 166, "pivot_root": 155, "swapon": 167, "swapoff": 168, "reboot": 169,
               "setns": 308, "open_by_handle_at": 304, "process_vm_readv": 310, "process_vm_writev": 311}
_SYS_CLONE, _SYS_CLONE3, _SYS_UNSHARE, _SYS_SOCKET = 56, 435, 272, 41
_ALLOWED_FAMILIES = (1, 2, 10)   # AF_UNIX, AF_INET, AF_INET6
_LD, _JEQ, _JSET, _RET, _JGE = 0x20, 0x15, 0x45, 0x06, 0x35   # LD|W|ABS, JEQ|K, JSET|K, RET|K, JGE|K
X32_BIT = 0x40000000   # x32-ABI calls carry this bit on the x86-64 arch and would dodge exact-number checks


def seccomp_program() -> bytes:
    """Classic BPF for bwrap --seccomp. Default allow; deny the list above; clone/unshare may not
    create a user namespace; clone3 gets ENOSYS (its flags sit in a struct a filter cannot read, so
    glibc falls back to clone); sockets limited to unix, inet, inet6."""
    if platform.machine() != "x86_64":
        raise Refused(f"no seccomp filter for {platform.machine()}: refusing to run without one")
    prog: list[tuple] = []          # (code, k, jt_label, jf_label)
    at: dict[str, int] = {}

    def ins(code, k, jt=None, jf=None):
        prog.append((code, k, jt, jf))

    def here(name):
        at[name] = len(prog)

    ins(_LD, 4)                                    # seccomp_data.arch
    ins(_JEQ, AUDIT_ARCH_X86_64, None, "kill")
    ins(_LD, 0)                                    # seccomp_data.nr
    ins(_JGE, X32_BIT, "kill")                     # x32 ABI: no honest program uses it, and it dodges the list
    for nr in _DENY_EPERM.values():
        ins(_JEQ, nr, "eperm")
    for nr in _IO_URING:
        ins(_JEQ, nr, "enosys")
    ins(_JEQ, _SYS_CLONE3, "enosys")
    ins(_JEQ, _SYS_CLONE, "flags")
    ins(_JEQ, _SYS_UNSHARE, "flags")
    ins(_JEQ, _SYS_SOCKET, "family")
    ins(_RET, RET_ALLOW)
    here("flags")
    ins(_LD, 16)                                   # args[0], low 32 bits
    ins(_JSET, CLONE_NEWUSER, "eperm", "allow")
    here("family")
    ins(_LD, 16)
    for fam in _ALLOWED_FAMILIES:
        ins(_JEQ, fam, "allow")
    ins(_RET, RET_EPERM)
    here("allow"); ins(_RET, RET_ALLOW)
    here("eperm"); ins(_RET, RET_EPERM)
    here("enosys"); ins(_RET, RET_ENOSYS)
    here("kill"); ins(_RET, RET_KILL)

    out = b""
    for i, (code, k, jt, jf) in enumerate(prog):
        def off(label):
            if label is None:
                return 0
            d = at[label] - i - 1
            assert 0 <= d <= 255, (label, d)
            return d
        out += struct.pack("<HBBI", code, off(jt), off(jf), k)
    return out


_CG = {}


def cgroup_available() -> bool:
    """True if a systemd user scope with limits can be created (cgroup v2, no root needed)."""
    if "ok" not in _CG:
        _CG["ok"] = bool(shutil.which("systemd-run")) and subprocess.run(
            ["systemd-run", "--user", "--scope", "--quiet", "-p", "TasksMax=50", "/usr/bin/true"],
            capture_output=True, timeout=15).returncode == 0
    return _CG["ok"]


def _use_cgroup(policy: Policy) -> bool:
    if policy.cgroup == "off":
        return False
    if cgroup_available():
        return True
    if policy.cgroup == "require":
        raise Refused("cgroup v2 limits required but not available: refusing")
    return False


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
    cg = _use_cgroup(policy)
    a = (["systemd-run", "--user", "--scope", "--quiet", "-p", f"MemoryMax={policy.cg_mem_mb}M",
          "-p", "MemorySwapMax=0", "-p", f"TasksMax={policy.cg_tasks}", "-p", f"CPUQuota={policy.cg_cpu_pct}%"]
         if cg else [])
    a += ["bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--clearenv",
         "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr",
         "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
         "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for p in policy.ro:
        a += ["--ro-bind", p, p]
    for p in policy.rw:
        a += ["--bind", p, p]
    for k, v in policy.env.items():
        a += ["--setenv", k, v]
    a += ["--setenv", "PATH", "/usr/bin:/bin", "--chdir", policy.cwd]
    if policy.seccomp:
        a += ["--seccomp", "3"]                   # fd 3 is supplied by run()
    # prlimit stays as a second layer. With a real memory cgroup the address-space cap is dropped
    # (it counts reserved, not used, memory and breaks honest programs).
    a += ["--", "/usr/bin/prlimit", f"--nproc={policy.nproc}"]
    if not cg:
        a += [f"--as={policy.mem_mb * 1024 * 1024}"]
    a += [f"--cpu={policy.cpu_s}", f"--fsize={policy.fsize_mb * 1024 * 1024}", f"--nofile={policy.nofile}", "--"]
    return a + command


def run(policy: Policy, command: list[str]) -> tuple[int, str]:
    argv = build_argv(policy, command)
    prog = seccomp_program() if policy.seccomp else b""
    with tempfile.TemporaryFile() as f:
        f.write(prog)
        f.flush()
        f.seek(0)
        fd = f.fileno()

        def _place():                              # put the filter on fd 3 for the child
            if fd != 3:
                os.dup2(fd, 3)
            os.set_inheritable(3, True)
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                                preexec_fn=_place if policy.seccomp else None, close_fds=not policy.seccomp)
        cap, got, deadline = policy.max_output_mb * 1024 * 1024, bytearray(), time.monotonic() + policy.timeout_s
        sel = selectors.DefaultSelector()
        sel.register(proc.stdout, selectors.EVENT_READ)
        why = ""
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                why = "timeout"
                break
            if sel.select(min(left, 0.2)):
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                got += chunk
                if len(got) > cap:
                    why = "output cap"
                    break
            elif proc.poll() is not None:
                break
        if why:
            try:
                os.killpg(proc.pid, signal.SIGKILL)   # bwrap dies, its pid namespace dies with it
            except ProcessLookupError:
                pass
        proc.wait()
        text = bytes(got[:cap]).decode("utf-8", "replace").strip()
        return (-1 if why else proc.returncode), (why or text)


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

    time.sleep(0.5)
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
