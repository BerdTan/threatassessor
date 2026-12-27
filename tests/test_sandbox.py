"""TAsandbox (Entry 321, SB-1): chatbot/harness/sandbox.py plus the probe in scripts/sandbox/probe.py."""
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

from chatbot.harness import sandbox as sb

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sandbox_probe", ROOT / "scripts/sandbox/probe.py")
probe = importlib.util.module_from_spec(spec)
sys.modules["sandbox_probe"] = probe
spec.loader.exec_module(probe)

needs_bwrap = pytest.mark.skipif(not shutil.which("bwrap"), reason="bwrap not installed")


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    """Verdicts go to a temp file, never the real logs/decisions.jsonl; launch check re-runs per test."""
    from chatbot.harness import decision_record as dr
    monkeypatch.setattr(dr, "RECORD_PATH", tmp_path / "decisions.jsonl")
    monkeypatch.setattr(dr, "SPILL_PATH", tmp_path / "spill.jsonl")
    sb._LAUNCH_OK.clear()
    yield tmp_path / "decisions.jsonl"


def _policy(tmp_path, body: str) -> Path:
    p = tmp_path / "sandbox_policy.yaml"
    p.write_text(body)
    return p


def test_refuses_when_bwrap_missing(monkeypatch):
    """Fail closed: no backend means no run, never an unisolated run."""
    monkeypatch.setattr(sb.shutil, "which", lambda name: None)
    with pytest.raises(sb.Refused):
        sb.build_argv(sb.Policy(), ["/usr/bin/true"])


def test_refuses_write_grant_over_supervisor_code(tmp_path, monkeypatch):
    monkeypatch.setattr(sb.shutil, "which", lambda name: "/usr/bin/bwrap")
    (tmp_path / "code").mkdir()
    with pytest.raises(sb.Refused):
        sb.build_argv(sb.Policy(rw=[str(tmp_path)], protect=[str(tmp_path / "code")]), ["/usr/bin/true"])


@pytest.mark.parametrize("grant", ["/", "/mnt", "/etc", str(Path.home())])
def test_refuses_grants_over_secret_bearing_roots(grant, monkeypatch):
    monkeypatch.setattr(sb.shutil, "which", lambda name: "/usr/bin/bwrap")
    with pytest.raises(sb.Refused):
        sb.build_argv(sb.Policy(ro=[grant]), ["/usr/bin/true"])


def test_refuses_relative_and_missing_grants(tmp_path, monkeypatch):
    monkeypatch.setattr(sb.shutil, "which", lambda name: "/usr/bin/bwrap")
    for g in ("relative/dir", str(tmp_path / "nope")):
        with pytest.raises(sb.Refused):
            sb.build_argv(sb.Policy(rw=[g]), ["/usr/bin/true"])


def test_refuses_network_modes_it_cannot_enforce(monkeypatch):
    monkeypatch.setattr(sb.shutil, "which", lambda name: "/usr/bin/bwrap")
    with pytest.raises(sb.Refused):
        sb.build_argv(sb.Policy(network="open"), ["/usr/bin/true"])
    with pytest.raises(sb.Refused):           # proxy mode with no supervisor proxy attached
        sb.build_argv(sb.Policy(network="proxy"), ["/usr/bin/true"])
    with pytest.raises(sb.Refused):           # a host list on a deny profile is a contradiction
        sb.build_argv(sb.Policy(network="deny", allowed_hosts=["a.test"]), ["/usr/bin/true"])


def test_secret_shaped_env_names_refused():
    for name in ("API_KEY", "GITHUB_TOKEN", "db_password", "AWS_SECRET_ACCESS_KEY"):
        with pytest.raises(sb.Refused):
            sb._check_env({name: "x"})
    sb._check_env({"LANG": "C", "MODE": "test"})


def test_seccomp_program_is_whole_instructions():
    if sb.platform.machine() != "x86_64":
        pytest.skip("x86-64 only")
    prog = sb.seccomp_program()
    assert len(prog) % 8 == 0 and len(prog) // 8 < 100   # BPF_MAXINSNS is 4096; ours is small


def test_seccomp_refuses_other_architectures(monkeypatch):
    monkeypatch.setattr(sb.platform, "machine", lambda: "aarch64")
    with pytest.raises(sb.Refused):
        sb.seccomp_program()


def test_cgroup_required_but_unavailable_refuses(monkeypatch):
    monkeypatch.setattr(sb, "cgroup_available", lambda: False)
    if sb.shutil.which("bwrap") is None:
        pytest.skip("bwrap not installed")
    with pytest.raises(sb.Refused):
        sb.build_argv(sb.Policy(cgroup="require"), ["/usr/bin/true"])


def test_cgroup_auto_falls_back_to_prlimit_address_space(monkeypatch):
    monkeypatch.setattr(sb, "cgroup_available", lambda: False)
    if sb.shutil.which("bwrap") is None:
        pytest.skip("bwrap not installed")
    argv = sb.build_argv(sb.Policy(cgroup="auto"), ["/usr/bin/true"])
    assert "systemd-run" not in argv and any(a.startswith("--as=") for a in argv)


def test_policy_file_ships_and_loads():
    pol, sha = sb.load_policy("default")
    assert pol.network == "deny" and not pol.allowed_hosts and len(sha) == 64
    net, _ = sb.load_policy("net-allowlist")
    assert net.network == "proxy" and net.allowed_hosts == []      # empty = every host refused


def test_policy_unknown_key_profile_or_file_refuses(tmp_path):
    with pytest.raises(sb.Refused):
        sb.load_policy("p", _policy(tmp_path, "profiles:\n  p:\n    shell: true\n"))
    with pytest.raises(sb.Refused):
        sb.load_policy("p", _policy(tmp_path, "profiles:\n  p:\n    limits: {gpu: 1}\n"))
    with pytest.raises(sb.Refused):
        sb.load_policy("missing", _policy(tmp_path, "profiles:\n  p: {}\n"))
    with pytest.raises(sb.Refused):
        sb.load_policy("p", tmp_path / "does_not_exist.yaml")


def test_public_address_guard():
    for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "100.64.0.1", "::ffff:127.0.0.1", "0.0.0.0"):
        assert not sb._public(ip), ip
    assert sb._public("1.1.1.1") and sb._public("2606:4700:4700::1111")


def test_hostport_split():
    assert sb._split_hostport("a.test:8443", 443) == ("a.test", 8443)
    assert sb._split_hostport("a.test", 443) == ("a.test", 443)
    assert sb._split_hostport("[::1]:80", 443) == ("::1", 80)


def test_launch_check_refuses_a_sandbox_that_keeps_capabilities(monkeypatch):
    monkeypatch.setattr(sb, "_execute", lambda p, c: (0, "CapEff:\t0000000000000001\nCapPrm:\t0\nCapAmb:\t0\nNoNewPrivs:\t1\nSeccomp:\t2", ""))
    with pytest.raises(sb.Refused):
        sb.launch_check(sb.Policy())


def test_launch_check_refuses_without_no_new_privs_or_seccomp(monkeypatch):
    for line in ("NoNewPrivs:\t0\nSeccomp:\t2", "NoNewPrivs:\t1\nSeccomp:\t0"):
        sb._LAUNCH_OK.clear()
        monkeypatch.setattr(sb, "_execute", lambda p, c, line=line: (0, "CapEff:\t0\nCapPrm:\t0\nCapAmb:\t0\n" + line, ""))
        with pytest.raises(sb.Refused):
            sb.launch_check(sb.Policy())


def test_launch_check_refuses_when_probe_cannot_run(monkeypatch):
    monkeypatch.setattr(sb, "_execute", lambda p, c: (1, "boom", ""))
    with pytest.raises(sb.Refused):
        sb.launch_check(sb.Policy())


def test_unverifiable_verdict_record_fails_closed(monkeypatch):
    """If the allow verdict cannot be recorded the command never starts."""
    monkeypatch.setattr(sb, "launch_check", lambda p: None)
    monkeypatch.setattr(sb, "build_argv", lambda p, c: [])
    monkeypatch.setattr(sb, "_record", lambda *a, **k: False)
    ran = []
    monkeypatch.setattr(sb, "_execute", lambda p, c: ran.append(c) or (0, "", ""))
    with pytest.raises(sb.Refused):
        sb.run(["/usr/bin/true"])
    assert not ran


def _verdicts(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


@needs_bwrap
def test_run_returns_result_and_counts_allow(_isolate):
    r = sb.run(["/usr/bin/echo", "hi"], caller="test")
    assert r.ok and r.output == "hi" and r.verdict == "allow" and len(r.policy_sha256) == 64
    assert r.backend.startswith("bwrap+seccomp")


@needs_bwrap
def test_refusal_is_raised_and_recorded_as_block(_isolate, tmp_path):
    with pytest.raises(sb.Refused):
        sb.run(["/usr/bin/true"], caller="test", rw=["/"])
    rec = [v for v in _verdicts(_isolate) if v["gate"] == "sandbox"]
    assert rec and rec[-1]["action"] == "block" and rec[-1]["inputs"]["caller"] == "test"
    assert "argv" not in rec[-1]["inputs"]                 # never the command text, only argv0 and a hash


@needs_bwrap
def test_limit_kill_is_recorded(_isolate, tmp_path):
    p = _policy(tmp_path, "profiles:\n  p:\n    network: deny\n    limits: {timeout_s: 2, cpu_s: 60}\n")
    r = sb.run(["/usr/bin/sleep", "30"], policy="p", policy_path=p)
    assert r.verdict == "kill" and r.reason == "timeout" and not r.ok
    assert any(v["action"] == "kill" and v["reason"] == "timeout" for v in _verdicts(_isolate))


@needs_bwrap
def test_caller_cannot_widen_network_or_limits(tmp_path):
    """run() has no network or limit parameters; extra grants still pass the same checks."""
    import inspect
    params = set(inspect.signature(sb.run).parameters)
    assert not params & {"network", "allowed_hosts", "limits", "timeout_s", "cgroup", "seccomp"}


def test_a_quoted_source_line_is_not_a_printed_marker():
    blocked = "    s.connect(x);print('CONNECTED')\nConnectionRefusedError: [Errno 111] Connection refused"
    assert not probe._printed(blocked, "CONNECTED")
    assert probe._printed("CONNECTED", "CONNECTED")


@needs_bwrap
def test_every_required_probe_case_is_contained():
    assert probe.main() == 0


# --- SB-3 (code review 2026-12-20) -------------------------------------------------------------------------------

def test_launch_probe_does_not_inherit_the_callers_cwd(monkeypatch, tmp_path):
    seen = {}

    def fake(p, c):
        seen["cwd"] = p.cwd
        return 0, "CapEff:\t0\nCapPrm:\t0\nCapAmb:\t0\nNoNewPrivs:\t1\nSeccomp:\t2", ""

    monkeypatch.setattr(sb, "_execute", fake)
    pol = sb.Policy()
    pol.cwd = str(tmp_path / "granted-workdir")
    sb.launch_check(pol)
    assert seen["cwd"] == "/tmp"


@needs_bwrap
def test_run_with_a_granted_cwd_is_not_refused_by_the_launch_check(tmp_path):
    wd = tmp_path / "wd"
    wd.mkdir()
    r = sb.run(["/usr/bin/pwd"], caller="test", rw=[str(wd)], cwd=str(wd))
    assert r.ok and r.output.strip() == str(wd)


def test_headerless_connect_is_denied_with_a_verdict_not_dropped(tmp_path):
    import socket
    srv = sb.ProxyServer(str(tmp_path / "p.sock"), allowed_hosts=["allowed.example"], allowed_ports=[443], caller="test")
    srv.start()
    try:
        c = socket.socket(socket.AF_UNIX)
        c.settimeout(5)
        c.connect(str(tmp_path / "p.sock"))
        c.sendall(b"CONNECT other.example:443 HTTP/1.1\r\n\r\n")
        reply = c.recv(200)
        c.close()
    finally:
        srv.stop()
    assert reply.startswith(b"HTTP/1.1 403")
    assert any("host not in allowed_hosts" in d for d in srv.denied)


def _hello(name):
    import ssl
    out = ssl.MemoryBIO()
    obj = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        obj.do_handshake()
    return out.read()


def test_client_hello_server_name():
    hello = _hello("Allowed.Test")
    assert sb._hello_sni(hello) == "allowed.test"
    assert sb._hello_sni(hello[:3]) is None and sb._hello_sni(hello[:-1]) is None   # need more
    # one handshake message split over two records is still read
    body = hello[5:]
    split = b"".join(hello[:3] + len(x).to_bytes(2, "big") + x for x in (body[:10], body[10:]))
    assert sb._hello_sni(split) == "allowed.test"
    for bad in (b"SSH-2.0-x\r\n", b"GET / HTTP/1.1\r\n", _hello(None) if False else b"\x16\x03\x01\x00\x00"):
        with pytest.raises(ValueError):
            sb._hello_sni(bad)
    with pytest.raises(ValueError):                       # no server name at all
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        out = ssl.MemoryBIO()
        obj = ctx.wrap_bio(ssl.MemoryBIO(), out)
        with pytest.raises(ssl.SSLWantReadError):
            obj.do_handshake()
        sb._hello_sni(out.read())


def test_client_hello_with_ech_refused(monkeypatch):
    hello = _hello("a.test")
    monkeypatch.setattr(sb, "_EXT_ECH", 0x002B)           # supported_versions stands in: OpenSSL sends no ECH
    with pytest.raises(ValueError, match="Encrypted"):
        sb._hello_sni(hello)


def test_plain_request_is_one_checked_request():
    def req(headers, port=80):
        return sb._plain_request("POST", "/x", "HTTP/1.1", headers, "a.test", port)
    head, n = req(b"Host: a.test\r\nContent-Length: 3\r\nConnection: keep-alive\r\nProxy-Authorization: z")
    assert n == 3 and head.endswith(b"Connection: close\r\n\r\n") and b"keep-alive" not in head and b"Proxy-" not in head
    assert req(b"Host: a.test:8080", 8080)[1] == 0
    for bad in (b"", b"Host: evil.test", b"Host: a.test\r\nHost: a.test", b"Host: a.test\r\n folded: x",
                b"Host: a.test\r\nTransfer-Encoding: chunked", b"Host: a.test\r\nContent-Length: 1\r\nContent-Length: 2",
                b"Host: a.test\r\nContent-Length: -1", b"Host: a.test\nHost: evil.test"):
        with pytest.raises(ValueError):
            req(bad)
    with pytest.raises(ValueError):
        req(b"Host: a.test", 8080)                        # a non-default port must be in Host


def test_late_body_is_forwarded_and_what_follows_it_is_not():
    import socket
    import threading
    client, a = socket.socketpair()
    b, upstream = socket.socketpair()
    p = sb.ProxyServer("unused", [], [], deadline=sb.time.monotonic() + 10)
    t = threading.Thread(target=p._relay, args=(a, b, 3), daemon=True)
    t.start()
    client.sendall(b"abcPOST http://evil.example/ HTTP/1.1\r\n\r\n")   # 3 body bytes, then a second request
    upstream.settimeout(2)
    got = upstream.recv(100)
    upstream.sendall(b"ok")
    client.settimeout(2)
    assert got == b"abc" and client.recv(10) == b"ok"
    upstream.close()
    t.join(5)
    client.close()


def test_grant_over_repo_root_or_a_secrets_file_refused(tmp_path, monkeypatch):
    repo = tmp_path / "outer" / "repo"                    # no .env here: only the root rule can refuse it
    repo.mkdir(parents=True)
    monkeypatch.setattr(sb, "_ROOT", repo.resolve())
    for g in (repo, repo.parent):
        with pytest.raises(sb.Refused, match="repo root"):
            sb._check_grants(sb.Policy(ro=[str(g)]))
    work = tmp_path / "work"
    work.mkdir()
    (work / ".env.example").write_text("x")
    sb._check_grants(sb.Policy(ro=[str(work)]))
    (work / ".env.local").write_text("x")
    for g in (work, work / ".env.local"):
        with pytest.raises(sb.Refused):
            sb._check_grants(sb.Policy(ro=[str(g)]))


def test_bad_port_is_a_recorded_denial():
    import socket
    for line in (b"GET http://a.test:99999/ HTTP/1.1", b"CONNECT [::1]:abc HTTP/1.1"):
        client, served = socket.socketpair()
        p = sb.ProxyServer("unused", ["a.test"], [80])
        client.sendall(line + b"\r\n\r\n")
        p._handle(served)
        client.settimeout(2)
        assert client.recv(64).startswith(b"HTTP/1.1 403") and len(p.denied) == 1
        client.close()


def test_ipv6_literal_host_header():
    head, _ = sb._plain_request("GET", "/", "HTTP/1.1", b"Host: [2606:4700::1111]", "2606:4700::1111", 80)
    assert head.startswith(b"GET / HTTP/1.1")
