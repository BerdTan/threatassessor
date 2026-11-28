"""TP-2(a): clone_repo must not accept option-like, credentialed, non-http transports or internal hosts."""
import pytest
from unittest import mock

from chatbot.adapters import crawler
from chatbot.adapters.crawler import validate_git_url


def _public(monkeypatch, ip="93.184.216.34"):
    monkeypatch.setattr(crawler.__dict__.get("socket", __import__("socket")), "getaddrinfo",
                        lambda h, p, *a, **k: [(2, 1, 6, "", (ip, 0))])


@pytest.mark.parametrize("url", [
    "--upload-pack=touch /tmp/x", "-c core.sshCommand=id", "ext::sh -c id", "file:///etc",
    "ssh://git@github.com/a/b", "ftp://example.com/a.git", "https://user:pw@example.com/a.git",
    "https://example.com/a b.git", " https://example.com/a.git", "", "git@host:../../x y",
])
def test_rejects_hostile_forms(url, monkeypatch):
    _public(monkeypatch)
    with pytest.raises(ValueError):
        validate_git_url(url)


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.1", "::1"])
def test_rejects_internal_hosts(ip, monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *a, **k: [(2, 1, 6, "", (ip, 0))])
    with pytest.raises(ValueError, match="non-public"):
        validate_git_url("https://internal.example/a.git")


def test_accepts_public_https_and_scp(monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *a, **k: [(2, 1, 6, "", ("140.82.112.3", 0))])
    assert validate_git_url("https://github.com/a/b.git")
    assert validate_git_url("git@github.com:a/b.git")


def test_clone_repo_refuses_before_running_git(monkeypatch, tmp_path):
    with mock.patch.object(crawler.subprocess, "run") as run:
        with pytest.raises(RuntimeError, match="rejected"):
            crawler.clone_repo("--upload-pack=x", tmp_path)
        run.assert_not_called()


def test_clone_uses_separator_and_protocol_allowlist(monkeypatch, tmp_path):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *a, **k: [(2, 1, 6, "", ("140.82.112.3", 0))])
    with mock.patch.object(crawler.subprocess, "run") as run:
        run.return_value = mock.Mock(returncode=0, stderr="")
        crawler.clone_repo("https://github.com/a/b.git", tmp_path)
    cmd = run.call_args[0][0]
    assert "--" in cmd and cmd.index("--") < cmd.index("https://github.com/a/b.git")
    assert "protocol.allow=never" in cmd
