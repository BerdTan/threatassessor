"""SB-1 spike: the bubblewrap probe in scripts/sandbox/spike_bwrap.py (Entry 321)."""
import importlib.util
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("spike_bwrap", ROOT / "scripts/sandbox/spike_bwrap.py")
sb = importlib.util.module_from_spec(spec)
sys.modules["spike_bwrap"] = sb   # dataclasses look the module up by name
spec.loader.exec_module(sb)


def test_refuses_when_bwrap_missing(monkeypatch):
    """Fail closed: no backend means no run, never an unisolated run."""
    monkeypatch.setattr(sb.shutil, "which", lambda name: None)
    with pytest.raises(sb.Refused):
        sb.run(sb.Policy(), ["/usr/bin/true"])


def test_refuses_write_grant_over_supervisor_code(tmp_path, monkeypatch):
    monkeypatch.setattr(sb.shutil, "which", lambda name: "/usr/bin/bwrap")
    with pytest.raises(sb.Refused):
        sb.build_argv(sb.Policy(rw=[str(tmp_path)], protect=[str(tmp_path / "code")]), ["/usr/bin/true"])


def test_refuses_network_modes_it_cannot_enforce(monkeypatch):
    monkeypatch.setattr(sb.shutil, "which", lambda name: "/usr/bin/bwrap")
    with pytest.raises(sb.Refused):
        sb.build_argv(sb.Policy(network="proxy"), ["/usr/bin/true"])


def test_seccomp_program_is_whole_instructions():
    if sb.platform.machine() != "x86_64":
        pytest.skip("x86-64 only")
    prog = sb.seccomp_program()
    assert len(prog) % 8 == 0 and len(prog) // 8 < 100   # BPF_MAXINSNS is 4096; ours is small


@pytest.mark.skipif(not shutil.which("bwrap"), reason="bwrap not installed")
def test_every_required_case_is_contained():
    assert sb.main() == 0


def test_cgroup_required_but_unavailable_refuses(monkeypatch):
    mod = sb
    monkeypatch.setattr(mod, "cgroup_available", lambda: False)
    if mod.shutil.which("bwrap") is None:
        pytest.skip("bwrap not installed")
    with pytest.raises(mod.Refused):
        mod.build_argv(mod.Policy(cgroup="require"), ["/usr/bin/true"])


def test_cgroup_auto_falls_back_to_prlimit_address_space(monkeypatch):
    mod = sb
    monkeypatch.setattr(mod, "cgroup_available", lambda: False)
    if mod.shutil.which("bwrap") is None:
        pytest.skip("bwrap not installed")
    argv = mod.build_argv(mod.Policy(cgroup="auto"), ["/usr/bin/true"])
    assert "systemd-run" not in argv and any(a.startswith("--as=") for a in argv)
