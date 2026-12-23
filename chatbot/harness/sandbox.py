"""TAsandbox (Entry 321, SB-1): the one place where TA runs code it did not write.

Scope (author, 2026-12-16): the ring fence is for agent execution only (code a managed agent
writes, tests TT-1 generates, an outside tool an agent runs). Not the rest of TA's flow, and not
in-process tool handlers: an OS sandbox cannot contain those.

    from chatbot.harness import sandbox
    res = sandbox.run(["/usr/bin/python3", "-c", "print(1)"], policy="default", caller="agent-x")

What it does
- Policy is data: `policies/sandbox.yaml` (hashed; unknown keys refused). Callers may add read/write
  grants, env and a cwd for one run; they can never widen network or limits.
- Isolation: bubblewrap (all namespaces, cleared env, no capabilities, private /tmp, read-only
  narrow system binds) + a hand-built seccomp filter + cgroup v2 limits (systemd user scope) +
  prlimit second layer + an output cap + a wall-clock kill of the whole sandbox.
- Network: `deny` (no interfaces but loopback) or `proxy` (a name allowlist enforced by a
  host-side proxy: exact host match, port list, and a public-address check after DNS so an allowed
  name cannot be pointed at the host or the LAN). Hostnames are what MXC leaves to an outside proxy.
- Fail closed: no backend, a field this machine cannot enforce, a write grant over TA's own code,
  a grant over a secret-bearing root, a secret-shaped env name, a failed launch check, or a verdict
  that cannot be recorded: the run is refused (`SandboxRefused`), never run unisolated.
- Launch check (borrowed from MXC): before the first run per setup, a probe inside the sandbox must
  show empty capability sets, no_new_privs and seccomp on, else refuse.
- Every run is a DR-1 verdict (gate `sandbox`; proxy connections use gate `sandbox_proxy`).
  Model spend is the caller's gate; this module spends no tokens.

Proxy mode checks who a connection is for, not what is said on it: a tunnel must name the allowed host in
its TLS ClientHello, a plain request must name it in Host and is the only request on its connection. The
Host header inside TLS is not seen, so a shared server or CDN behind an allowed name can still route on it.
Browsers (Chromium, Firefox) send a placeholder Encrypted Client Hello, so their https tunnels are refused.

Limits stated plainly: software isolation on a shared kernel (not a VM); x86-64 seccomp only (other
architectures refuse); a Unix socket inside a directory you grant is reachable (the one proxy socket
directory is the only socket TA binds); cgroup limits need a systemd user manager (else prlimit only,
and `cgroup: require` refuses).
"""
from __future__ import annotations

import dataclasses
import hashlib
import ipaddress
import logging
import os
import platform
import re
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

_ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = _ROOT / "policies" / "sandbox.yaml"
TIMEOUT_S = 20


class Refused(Exception):
    """Fail closed: the isolation the policy asks for cannot be given."""


SandboxRefused = Refused


@dataclass
class Policy:
    name: str = "adhoc"
    ro: list[str] = field(default_factory=list)       # host paths visible read-only
    rw: list[str] = field(default_factory=list)       # host paths visible read-write
    env: dict[str, str] = field(default_factory=dict) # the only variables the child sees
    network: str = "deny"                              # "deny" or "proxy"
    allowed_hosts: list[str] = field(default_factory=list)  # proxy mode: exact host names
    allowed_ports: list[int] = field(default_factory=lambda: [80, 443])
    protect: list[str] = field(default_factory=list)  # supervisor paths no grant may cover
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
    proxy_dir: str = ""      # runtime only: set by run() when network == "proxy"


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
# The new mount API and pidfd_getfd/send_signal (no honest caller here), and memfd_create/pidfd_open, which
# answer ENOSYS so libraries that probe for them fall back (added after comparing with OpenShell, SB-4).
_DENY_EPERM.update({"open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432,
                    "fspick": 433, "mount_setattr": 442, "pidfd_getfd": 438, "pidfd_send_signal": 424})
_DENY_ENOSYS = {"memfd_create": 319, "pidfd_open": 434}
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
    for nr in (*_IO_URING, *_DENY_ENOSYS.values()):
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


# ---- cgroup v2 limits through a systemd user scope (no root) ------------------------------
_CG: dict = {}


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


# ---- grants -------------------------------------------------------------------------------
def _covers(grant: str, protected: str) -> bool:
    g, p = Path(grant).resolve(), Path(protected).resolve()
    return g == p or g in p.parents or p in g.parents


def _forbidden_roots() -> list[Path]:
    """A grant equal to or above any of these exposes secrets or the host. A grant inside them
    (a work directory under the home directory, say) is fine."""
    roots = ["/", "/mnt", "/etc", "/proc", "/dev", "/sys", "/run", "/var", "/root", "/boot", "/home",
             str(Path.home())]
    return [Path(r).resolve() for r in roots]


def _check_grants(policy: Policy) -> None:
    for g in [*policy.ro, *policy.rw]:
        gp = Path(g)
        if not gp.is_absolute():
            raise Refused(f"grant {g!r} is not an absolute path")
        gr = gp.resolve()
        if not gr.exists():
            raise Refused(f"grant {g} does not exist")
        for f in _forbidden_roots():
            if gr == f or gr in f.parents:
                raise Refused(f"grant {g} covers {f}, which holds host secrets or the host itself")
    for g in [*policy.ro, *policy.rw]:
        gp = Path(g).resolve()
        if gp == _ROOT or gp in _ROOT.parents:
            raise Refused(f"grant {g} covers TA's repo root, which holds its keys: grant a subfolder instead")
        for f in [gp, *(gp.glob(".env*") if gp.is_dir() else [])]:
            if f.name.startswith(".env") and not f.name.endswith(".example"):
                raise Refused(f"grant {g} exposes {f.name}, a secrets file")
    for g in policy.rw:
        for p in policy.protect:
            if _covers(g, p):
                raise Refused(f"write grant {g} covers supervisor path {p}")
    for g in policy.ro:
        for p in policy.protect:
            gr, pr = Path(g).resolve(), Path(p).resolve()
            if gr in pr.parents and gr != pr:
                raise Refused(f"read grant {g} contains supervisor path {p}")


_SECRET_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|COOKIE|AUTH)", re.I)


def _check_env(env: dict[str, str]) -> None:
    for k in env:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
            raise Refused(f"bad environment variable name {k!r}")
        if _SECRET_NAME.search(k):
            raise Refused(f"environment variable {k!r} looks like a secret: the sandbox gets no secrets")


def _system_binds() -> list[tuple[str, str]]:
    """Narrow read-only system view: only what programs need to start, not /usr/sbin, /usr/local,
    /usr/libexec, /usr/src or /etc. (symlink name, target) pairs follow."""
    return [d for d in ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/share") if Path(d).is_dir()]


def build_argv(policy: Policy, command: list[str]) -> list[str]:
    if shutil.which("bwrap") is None:
        raise Refused("bwrap not installed: refusing to run unisolated")
    if policy.network not in ("deny", "proxy"):
        raise Refused(f"network mode {policy.network!r} is not one this backend enforces")
    if policy.network == "proxy" and not policy.proxy_dir:
        raise Refused("proxy network mode needs the supervisor's proxy; none is attached: refusing")
    if policy.network == "deny" and policy.allowed_hosts:
        raise Refused("allowed_hosts set but network is deny: contradictory policy, refusing")
    _check_grants(policy)
    cg = _use_cgroup(policy)
    a = (["systemd-run", "--user", "--scope", "--quiet", "-p", f"MemoryMax={policy.cg_mem_mb}M",
          "-p", "MemorySwapMax=0", "-p", f"TasksMax={policy.cg_tasks}", "-p", f"CPUQuota={policy.cg_cpu_pct}%"]
         if cg else [])
    a += ["bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--clearenv", "--cap-drop", "ALL"]
    for d in _system_binds():
        a += ["--ro-bind", d, d]
    for link in ("bin", "lib", "lib64"):
        if Path("/usr", link).is_dir():
            a += ["--symlink", f"usr/{link}", f"/{link}"]
    a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    if policy.network == "proxy":
        for d in ("/etc/ssl/certs", "/usr/share/ca-certificates"):   # TLS ends inside the sandbox
            if Path(d).is_dir() and not any(d.startswith(s) for s in _system_binds()):
                a += ["--ro-bind", d, d]
        a += ["--ro-bind", policy.proxy_dir, PROXY_MOUNT]
    for p in policy.ro:
        a += ["--ro-bind", p, p]
    for p in policy.rw:
        a += ["--bind", p, p]
    env = dict(policy.env)
    if policy.network == "proxy":
        url = f"http://127.0.0.1:{PROXY_PORT}"
        env.update({"HTTP_PROXY": url, "HTTPS_PROXY": url, "http_proxy": url, "https_proxy": url,
                    "NO_PROXY": "", "no_proxy": ""})
    for k, v in env.items():
        a += ["--setenv", k, v]
    a += ["--setenv", "PATH", "/usr/bin:/bin", "--chdir", policy.cwd]
    if policy.seccomp:
        a += ["--seccomp", "{SECCOMP_FD}"]        # replaced with the real descriptor in _execute
    # prlimit stays as a second layer. With a real memory cgroup the address-space cap is dropped
    # (it counts reserved, not used, memory and breaks honest programs).
    a += ["--", "/usr/bin/prlimit", f"--nproc={policy.nproc}"]
    if not cg:
        a += [f"--as={policy.mem_mb * 1024 * 1024}"]
    a += ["--core=0:0"]                            # hard limit too, so the child cannot raise it
    a += [f"--cpu={policy.cpu_s}", f"--fsize={policy.fsize_mb * 1024 * 1024}", f"--nofile={policy.nofile}", "--"]
    if policy.network == "proxy":
        a += ["/usr/bin/python3", "-I", f"{PROXY_MOUNT}/fwd.py", f"{PROXY_MOUNT}/proxy.sock", str(PROXY_PORT)]
    return a + command


# ---- the proxy: a name allowlist the sandbox cannot widen ---------------------------------
PROXY_MOUNT = "/ta_proxy"
PROXY_PORT = 3128
_ALLOW_PRIVATE_FOR_TESTS = False     # tests and the probe only; never a policy key

# Runs inside the sandbox: listen on loopback, relay each connection to the host's Unix socket,
# then exec the command. The listener dies with the sandbox (its pid namespace).
_FWD = r'''
import os, socket, sys, threading
SOCK, PORT, CMD = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", PORT)); srv.listen(64)
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
if os.fork() == 0:
    while True:
        try: c, _ = srv.accept()
        except OSError: os._exit(0)
        u = socket.socket(socket.AF_UNIX)
        try: u.connect(SOCK)
        except OSError: c.close(); continue
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()
srv.close()
os.execvp(CMD[0], CMD)
'''


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_global and not a.is_multicast


def _resolve(host: str, port: int) -> list[str]:
    return [ai[4][0] for ai in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def _split_hostport(target: str, default_port: int) -> tuple[str, int]:
    if target.startswith("["):                      # [v6]:port
        h, _, rest = target[1:].partition("]")
        return h, int(rest[1:]) if rest.startswith(":") else default_port
    h, sep, p = target.rpartition(":")
    if sep and p.isdigit():
        return h, int(p)
    return target, default_port


_MAX_HELLO = 64 * 1024
_EXT_SNI, _EXT_ECH = 0x0000, 0xFE0D


def _hello_sni(data: bytes) -> Optional[str]:
    """Server name in a TLS ClientHello. None = need more bytes. ValueError = not a ClientHello that
    names exactly one host in the clear (not TLS, no SNI, two SNIs, or Encrypted Client Hello)."""
    hs, i = b"", 0
    while len(hs) < 4 or len(hs) < 4 + int.from_bytes(hs[1:4], "big"):   # may span several records
        if data[i:i + 1] not in (b"", b"\x16"):
            raise ValueError("not a TLS handshake")
        if len(data) < i + 5:
            return None
        n = int.from_bytes(data[i + 3:i + 5], "big")
        if len(data) < i + 5 + n:
            return None
        if not n:
            raise ValueError("empty TLS record")
        hs += data[i + 5:i + 5 + n]
        i += 5 + n
    if hs[0] != 1:
        raise ValueError("not a ClientHello")
    body = hs[4:4 + int.from_bytes(hs[1:4], "big")]
    p = 34                                          # version + random

    def take(width: int) -> bytes:
        nonlocal p
        n = int.from_bytes(body[p:p + width], "big")
        chunk = body[p + width:p + width + n]
        if p + width > len(body) or len(chunk) != n:
            raise ValueError("truncated ClientHello")
        p += width + n
        return chunk

    take(1), take(2), take(1)                       # session id, cipher suites, compression
    ext, j, names = take(2), 0, []
    while j + 4 <= len(ext):
        kind, n = int.from_bytes(ext[j:j + 2], "big"), int.from_bytes(ext[j + 2:j + 4], "big")
        val = ext[j + 4:j + 4 + n]
        if kind == _EXT_ECH:
            raise ValueError("Encrypted Client Hello hides the real name")
        if kind == _EXT_SNI:
            if len(val) < 5 or val[2] != 0 or int.from_bytes(val[3:5], "big") != len(val) - 5:
                raise ValueError("SNI is not a single host name")
            names.append(val[5:].decode("ascii").lower())
        j += 4 + n
    if len(names) != 1:
        raise ValueError("no single server name")
    return names[0]


_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HOP_HEADERS = {"connection", "proxy-connection", "proxy-authorization", "keep-alive", "upgrade", "te"}


def _plain_request(method: str, path: str, ver: str, header_block: bytes, host: str, port: int) -> tuple[bytes, int]:
    """(head to send upstream, body length). Exactly one request: the Host header must name the host
    that was checked, the body is bounded by Content-Length, and anything ambiguous is a ValueError."""
    if not _TOKEN.fullmatch(method) or ver not in ("HTTP/1.0", "HTTP/1.1"):
        raise ValueError("malformed request line")
    lines = header_block.split(b"\r\n") if header_block else []
    out, hosts, lengths = [f"{method} {path} {ver}".encode("latin-1")], [], []
    for line in lines:
        if not line:
            continue
        name, sep, value = line.decode("latin-1").partition(":")
        if not sep or not _TOKEN.fullmatch(name) or "\r" in value or "\n" in value or "\0" in value:
            raise ValueError("malformed header")
        low, value = name.lower(), value.strip()
        if low == "transfer-encoding":
            raise ValueError("chunked request bodies are not forwarded")
        if low == "host":
            hosts.append(value.lower())
        if low == "content-length":
            lengths.append(value)
        if low not in _HOP_HEADERS:
            out.append(line)
    name = f"[{host}]" if ":" in host else host              # an IPv6 literal is bracketed in Host
    allowed = {f"{name}:{port}"} | ({name} if port == 80 else set())
    if len(hosts) != 1 or hosts[0] not in allowed:
        raise ValueError("Host header does not match the requested host")
    if len(lengths) > 1 or (lengths and not re.fullmatch(r"[0-9]{1,12}", lengths[0])):
        raise ValueError("bad Content-Length")
    out.append(b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n", int(lengths[0]) if lengths else 0


class ProxyServer:
    """Host-side proxy on a Unix socket. CONNECT and plain-http requests only. A host is reachable
    only when its exact lower-case name is in `allowed_hosts` (the TAchannel rule), its port is in
    `allowed_ports`, and every address it resolves to is public: so an allowed name cannot be
    pointed at the host's own services or the LAN. A CONNECT tunnel must open with a TLS ClientHello
    naming that host; a plain-http connection carries one request whose Host header names it. Each
    denial is a DR-1 block verdict. Not inspected: anything inside the TLS session, including the
    Host header there."""

    def __init__(self, sock_path: str, allowed_hosts: list[str], allowed_ports: list[int],
                 caller: str = "", max_mb: int = 8, deadline: float = 0.0):
        self.path = sock_path
        self.hosts = {h.lower() for h in allowed_hosts}
        self.ports = set(int(p) for p in allowed_ports)
        self.caller = caller
        self.max_bytes = max_mb * 1024 * 1024
        self.deadline = deadline or time.monotonic() + TIMEOUT_S
        self._stop = threading.Event()
        self.srv: Optional[socket.socket] = None
        self.denied: list[str] = []

    def start(self) -> None:
        self.srv = socket.socket(socket.AF_UNIX)
        self.srv.bind(self.path)
        os.chmod(self.path, 0o600)
        self.srv.listen(32)
        self.srv.settimeout(0.2)
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self.srv:
            try:
                self.srv.close()
            except OSError:
                pass

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _record(self, action: str, reason: str, host: str, port: int) -> None:
        try:
            from chatbot.harness import decision_record
            decision_record.record_verdict("sandbox_proxy", action, reason,
                                           {"host": host[:255], "port": port, "caller": self.caller})
        except Exception:
            logger.error("sandbox proxy: could not record %s for %s", action, host)

    def _deny(self, c: socket.socket, reason: str, host: str = "", port: int = 0) -> None:
        self.denied.append(f"{host}:{port} {reason}")
        self._record("block", reason, host, port)
        try:
            c.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass
        c.close()

    def _drop(self, c: socket.socket, reason: str, host: str, port: int) -> None:
        """Deny after the tunnel was already answered: an HTTP 403 would be read as TLS, so just close."""
        self.denied.append(f"{host}:{port} {reason}")
        self._record("block", reason, host, port)
        c.close()

    def _handle(self, c: socket.socket) -> None:
        try:
            c.settimeout(10)
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 16384:
                d = c.recv(4096)
                if not d:
                    c.close()
                    return
                head += d
            if b"\r\n\r\n" not in head:
                return self._deny(c, "request head too large")
            first, _, rest = head.partition(b"\r\n")
            parts = first.decode("latin-1").split(" ")
            if len(parts) != 3:
                return self._deny(c, "malformed request line")
            method, target, ver = parts
            tunnel = method.upper() == "CONNECT"
            after = head.split(b"\r\n\r\n", 1)[1]            # bytes already sent after the head (a header-less CONNECT leaves rest == b"\r\n": SB-3)
            if tunnel:
                try:
                    host, port = _split_hostport(target, 443)
                except ValueError:
                    return self._deny(c, "malformed request target")
            else:
                try:
                    u = urlsplit(target)
                    host, port = u.hostname, u.port or 80       # .port raises on a bad port
                except ValueError:
                    return self._deny(c, "malformed request target")
                if u.scheme != "http" or not host:
                    return self._deny(c, "only CONNECT and absolute http:// requests")
                path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            host = host.lower()
            if port not in self.ports:
                return self._deny(c, "port not allowed", host, port)
            if host not in self.hosts:
                return self._deny(c, "host not in allowed_hosts", host, port)
            try:
                addrs = _resolve(host, port)
            except OSError:
                return self._deny(c, "name did not resolve", host, port)
            if not _ALLOW_PRIVATE_FOR_TESTS and not all(_public(a) for a in addrs):
                return self._deny(c, "name resolves to a non-public address", host, port)
            body_len = None                             # tunnel: client bytes are not bounded
            if tunnel:                                  # nothing goes upstream until the hello checks out
                c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                outgoing = after
                try:
                    while (name := _hello_sni(outgoing)) is None:
                        d = c.recv(4096)
                        if not d or len(outgoing) + len(d) > _MAX_HELLO:
                            raise ValueError("no complete ClientHello")
                        outgoing += d
                    if name != host:
                        raise ValueError("TLS server name does not match the CONNECT host")
                except (ValueError, OSError) as exc:
                    reason = str(exc) if isinstance(exc, ValueError) else "no ClientHello"
                    return self._drop(c, reason[:120], host, port)
            else:
                try:
                    req, length = _plain_request(method, path, ver, rest.split(b"\r\n\r\n", 1)[0]
                                                 if not rest.startswith(b"\r\n") else b"", host, port)
                except ValueError as exc:
                    return self._deny(c, str(exc)[:120], host, port)
                body = after[:length]                   # anything past the body is a second request: dropped
                outgoing, body_len = req + body, length - len(body)
            up = None
            for a in addrs:
                try:
                    up = socket.create_connection((a, port), timeout=10)
                    break
                except OSError:
                    continue
            if up is None:
                return (self._drop if tunnel else self._deny)(c, "upstream connect failed", host, port)
            self._record("allow", "", host, port)
            if outgoing:
                up.sendall(outgoing)
            self._relay(c, up, body_len)
        except Exception:
            try:
                c.close()
            except OSError:
                pass

    def _relay(self, a: socket.socket, b: socket.socket, a_budget: Optional[int] = None) -> None:
        """Pipe both ways. `a_budget` caps what the client may still send (a plain request's body);
        after that the client is no longer read, so only the answer flows."""
        sel = selectors.DefaultSelector()
        a.setblocking(False)
        b.setblocking(False)
        if a_budget != 0:
            sel.register(a, selectors.EVENT_READ, b)
        sel.register(b, selectors.EVENT_READ, a)
        total, idle = 0, time.monotonic()
        try:
            while not self._stop.is_set() and time.monotonic() < self.deadline:
                ev = sel.select(0.5)
                if not ev and time.monotonic() - idle > 30:
                    break
                for key, _ in ev:
                    try:
                        d = key.fileobj.recv(65536)
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not d:
                        return
                    idle = time.monotonic()
                    if key.fileobj is a and a_budget is not None:
                        d, a_budget = d[:a_budget], max(0, a_budget - len(d))
                        if not a_budget:
                            sel.unregister(a)
                    total += len(d)
                    if total > self.max_bytes:
                        return
                    key.data.setblocking(True)
                    key.data.sendall(d)
                    key.data.setblocking(False)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.close()
                except OSError:
                    pass


# ---- running ------------------------------------------------------------------------------
def _execute(policy: Policy, command: list[str]) -> tuple[int, str, str]:
    """Low level: (returncode, text, why). why is "" or "timeout" / "output cap"; returncode -1 then."""
    argv = build_argv(policy, command)
    prog = seccomp_program() if policy.seccomp else b""
    with tempfile.TemporaryFile() as f:
        f.write(prog)
        f.flush()
        f.seek(0)
        fd = f.fileno()
        if "{SECCOMP_FD}" in argv:
            argv[argv.index("{SECCOMP_FD}")] = str(fd)   # our own slot is first; the command comes after "--"
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
                                pass_fds=(fd,) if policy.seccomp else ())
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
        return (-1 if why else proc.returncode), text, why


def execute(policy: Policy, command: list[str]) -> tuple[int, str]:
    """Probe-shaped wrapper: (returncode, text) where text is the stop reason when a limit killed it."""
    rc, text, why = _execute(policy, command)
    return rc, (why or text)


_LAUNCH_OK: dict = {}


def launch_check(policy: Policy) -> None:
    """MXC waits at launch until the sandbox shows empty capability sets and no_new_privs. Same here:
    run a probe inside a sandbox built the same way (network deny) and refuse on any surprise."""
    key = (policy.seccomp, policy.cgroup, _use_cgroup(policy), os.getuid())
    if _LAUNCH_OK.get(key):
        return
    # cwd is reset: the probe mounts nothing, and a caller's cwd (a granted workdir) would not exist inside it, so bwrap's
    # --chdir failed and every run with a granted cwd was refused as "not isolated" (code review 2026-12-20, SB-3)
    probe = dataclasses.replace(policy, network="deny", allowed_hosts=[], proxy_dir="", ro=[], rw=[],
                                env={}, timeout_s=15, cwd="/tmp")
    rc, text, why = _execute(probe, ["/usr/bin/grep", "-E", "^(CapEff|CapPrm|CapAmb|NoNewPrivs|Seccomp):",
                                     "/proc/self/status"])
    got = {}
    for line in text.splitlines():
        k, _, v = line.partition(":")
        got[k.strip()] = v.strip()
    try:
        ok = (rc == 0 and int(got["CapEff"], 16) == 0 and int(got["CapPrm"], 16) == 0
              and int(got["CapAmb"], 16) == 0 and got["NoNewPrivs"] == "1"
              and (got["Seccomp"] == "2" or not policy.seccomp))
    except (KeyError, ValueError):
        ok = False
    if not ok:
        raise Refused(f"launch check failed (rc={rc}, {why or got}): the sandbox is not as isolated as asked")
    _LAUNCH_OK[key] = True


# ---- policy file --------------------------------------------------------------------------
_PROFILE_KEYS = {"network", "allowed_hosts", "allowed_ports", "ro", "rw", "env", "cwd", "limits",
                 "cgroup", "cgroup_limits", "seccomp"}
_LIMIT_KEYS = {"nproc": "nproc", "mem_mb": "mem_mb", "cpu_s": "cpu_s", "fsize_mb": "fsize_mb",
               "nofile": "nofile", "timeout_s": "timeout_s", "max_output_mb": "max_output_mb"}
_CG_KEYS = {"mem_mb": "cg_mem_mb", "tasks": "cg_tasks", "cpu_pct": "cg_cpu_pct"}


def load_policy(name: str = "default", path: Any = None) -> tuple[Policy, str]:
    """(Policy, sha256 of the file). Unknown keys, an unknown profile or an unreadable file refuse."""
    import yaml
    p = Path(path or POLICY_PATH)
    try:
        raw = p.read_bytes()
        data = yaml.safe_load(raw) or {}
    except Exception as exc:
        raise Refused(f"sandbox policy unreadable ({type(exc).__name__}): refusing") from exc
    sha = hashlib.sha256(raw).hexdigest()
    prof = (data.get("profiles") or {}).get(name) if isinstance(data, dict) else None
    if not isinstance(prof, dict):
        raise Refused(f"sandbox profile {name!r} not found: refusing")
    extra = set(prof) - _PROFILE_KEYS
    if extra:
        raise Refused(f"sandbox profile {name!r} has unknown keys {sorted(extra)}: refusing")
    pol = Policy(name=name, protect=[str(_ROOT)])
    for k in ("network", "cwd", "cgroup", "seccomp"):
        if k in prof:
            setattr(pol, k, prof[k])
    for k in ("allowed_hosts", "allowed_ports", "ro", "rw"):
        if k in prof:
            setattr(pol, k, list(prof[k] or []))
    pol.env = {str(k): str(v) for k, v in (prof.get("env") or {}).items()}
    for sect, keymap in (("limits", _LIMIT_KEYS), ("cgroup_limits", _CG_KEYS)):
        for k, v in (prof.get(sect) or {}).items():
            if k not in keymap:
                raise Refused(f"sandbox profile {name!r}: unknown {sect} key {k!r}: refusing")
            setattr(pol, keymap[k], int(v))
    if pol.cgroup not in ("require", "auto", "off"):
        raise Refused(f"sandbox profile {name!r}: cgroup must be require, auto or off")
    return pol, sha


@dataclass
class SandboxResult:
    exit_code: int
    output: str
    backend: str
    policy: str
    policy_sha256: str
    verdict: str              # "allow" (it ran to the end) or "kill" (a limit stopped it)
    reason: str               # "" or "timeout" / "output cap"
    duration_s: float
    proxy_denied: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.verdict == "allow" and self.exit_code == 0


def _record(gate: str, action: str, reason: str, inputs: dict) -> bool:
    try:
        from chatbot.harness import decision_record
        return decision_record.record_verdict(gate, action, reason, inputs)
    except Exception:
        return False


def run(command: list[str], policy: str = "default", caller: str = "unknown", *,
        ro: Optional[list[str]] = None, rw: Optional[list[str]] = None,
        env: Optional[dict[str, str]] = None, cwd: Optional[str] = None,
        policy_path: Any = None) -> SandboxResult:
    """Run one command inside the sandbox. May add grants, env and a cwd for this run; network and
    limits come only from the policy file. Raises SandboxRefused (and records a block verdict) when
    the isolation cannot be given; there is no unisolated fallback."""
    argv0 = command[0] if command else ""
    inputs = {"caller": caller, "profile": policy, "argv0": argv0[:200],
              "argv_sha256": hashlib.sha256("\0".join(command).encode()).hexdigest()}
    pol = None
    sha = ""
    proxy: Optional[ProxyServer] = None
    pdir: Optional[str] = None
    try:
        if not command:
            raise Refused("empty command")
        pol, sha = load_policy(policy, policy_path)
        inputs["policy_sha256"] = sha
        pol.ro += list(ro or [])
        pol.rw += list(rw or [])
        extra_env = dict(env or {})
        _check_env({**pol.env, **extra_env})
        pol.env.update(extra_env)
        if cwd:
            pol.cwd = cwd
        if pol.network == "proxy":
            pdir = tempfile.mkdtemp(prefix="ta_sbproxy_")
            os.chmod(pdir, 0o700)
            Path(pdir, "fwd.py").write_text(_FWD)
            pol.proxy_dir = pdir
        build_argv(pol, ["/usr/bin/true"])      # every refusal that does not need a run, before one
        launch_check(pol)
        if not _record("sandbox", "allow", "", inputs):
            raise Refused("verdict could not be recorded: failing closed")
    except Refused as exc:
        if pdir:
            shutil.rmtree(pdir, ignore_errors=True)
        _record("sandbox", "block", str(exc)[:300], inputs)
        raise
    except Exception as exc:                    # anything unexpected is a refusal, not a run
        if pdir:
            shutil.rmtree(pdir, ignore_errors=True)
        _record("sandbox", "block", f"unexpected {type(exc).__name__}", inputs)
        raise Refused(f"unexpected {type(exc).__name__}: refusing") from exc
    t0 = time.monotonic()
    try:
        if pol.network == "proxy":
            proxy = ProxyServer(str(Path(pdir, "proxy.sock")), pol.allowed_hosts, pol.allowed_ports, caller,
                                deadline=t0 + pol.timeout_s + 2)
            proxy.start()
        rc, text, why = _execute(pol, command)
    finally:
        if proxy:
            proxy.stop()
        if pdir:
            shutil.rmtree(pdir, ignore_errors=True)
    verdict = "kill" if why else "allow"
    if why:
        _record("sandbox", "kill", why, inputs)
    return SandboxResult(rc, text, "bwrap+seccomp" + ("+cgroup" if _use_cgroup(pol) else "+prlimit"),
                         pol.name, sha, verdict, why, round(time.monotonic() - t0, 3),
                         list(proxy.denied) if proxy else [])
