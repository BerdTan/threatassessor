"""secret-scrub skill: tests use fake secrets in tmp dirs only (Entry 329)."""
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "secret_scrub", Path(__file__).resolve().parents[2] / ".claude/skills/secret-scrub/scripts/secret_scrub.py")
ss = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ss)

KEY = "sk-test-AbCdEf0123456789ZyXwVu9876543210"
SLASHKEY = "ab/cd/ef0123456789/ZyXwVu9876543210=="


@pytest.fixture
def world(tmp_path):
    env = tmp_path / ".env"
    env.write_text(f"REAL_API_KEY={KEY}\nSLASH_TOKEN={SLASHKEY}\nSHORT_KEY=abc\nPLACEHOLDER_KEY=your-key-here\nNAME=harmless-value-here\n")
    d = tmp_path / "scan"
    d.mkdir()
    return tmp_path, env, d


def test_a_name_defined_twice_finds_both_values(tmp_path):
    """Found by the Betterleaks bake-off (Entry 332): the shadowed earlier value was invisible to the scrub."""
    env = tmp_path / ".env"
    env.write_text("DUP_API_KEY=dup-first-AbCdEf0123456789ZyXw\nDUP_API_KEY=dup-second-ZyXwVu9876543210AbCd\n")
    vals = {v for _, v in ss.collect_secrets({"secret_name_globs": ["*_KEY"], "min_secret_length": 16}, [str(env)], [])}
    assert b"dup-first-AbCdEf0123456789ZyXw" in vals and b"dup-second-ZyXwVu9876543210AbCd" in vals


def run(world, *extra):
    tmp, env, d = world
    return ss.main(["--env", str(env), "--path", str(d), "--no-default-locations",
                    "--project", str(tmp), "--home", str(tmp), *extra])


def test_dry_run_reports_and_changes_nothing(world, capsys):
    tmp, env, d = world
    f = d / "t.jsonl"
    f.write_text(json.dumps({"x": f"key is {KEY}"}) + "\n")
    before = f.read_bytes()
    assert run(world) == 1
    out = capsys.readouterr().out
    assert KEY not in out and "REAL_API_KEY" in out
    assert f.read_bytes() == before


def test_apply_removes_keeps_size_inode_and_jsonl_valid_and_is_idempotent(world):
    tmp, env, d = world
    f = d / "t.jsonl"
    f.write_text(json.dumps({"x": f"key is {KEY}"}) + "\n" + json.dumps({"y": "later line"}) + "\n")
    st = f.stat()
    assert run(world, "--apply") == 0
    assert KEY.encode() not in f.read_bytes()
    st2 = f.stat()
    assert (st2.st_size, st2.st_ino) == (st.st_size, st.st_ino)
    assert all(json.loads(line) for line in f.read_text().splitlines())
    assert run(world) == 0


def test_only_matched_bytes_change(world):
    tmp, env, d = world
    f = d / "a.log"
    pre, post = b"AAAA before ", b" after ZZZZ"
    f.write_bytes(pre + KEY.encode() + post)
    run(world, "--apply")
    data = f.read_bytes()
    assert data.startswith(pre) and data.endswith(post) and len(data) == len(pre) + len(KEY) + len(post)


def test_short_and_placeholder_values_are_not_secrets(world):
    tmp, env, d = world
    f = d / "n.txt"
    f.write_text("abc your-key-here harmless-value-here")
    before = f.read_bytes()
    assert run(world) == 0
    assert f.read_bytes() == before


def test_env_source_is_never_patched(world):
    tmp, env, d = world
    before = env.read_bytes()
    ss.main(["--env", str(env), "--path", str(env), "--no-default-locations", "--apply",
             "--project", str(tmp), "--home", str(tmp)])
    assert env.read_bytes() == before


def test_json_escaped_slash_variant_is_found(world):
    tmp, env, d = world
    f = d / "e.jsonl"
    f.write_text('{"k": "' + SLASHKEY.replace("/", "\\/") + '"}\n')
    assert run(world) == 1
    run(world, "--apply")
    assert "ZyXwVu" not in f.read_text()


def test_patterns_catch_a_key_not_in_env(world):
    tmp, env, d = world
    f = d / "p.txt"
    stray = "sk-ant-" + "q" * 40
    f.write_text("x " + stray + " y")
    ss_policy = Path(ss.POLICY_PATH)
    assert ss_policy.exists()
    assert run(world) == 0
    assert run(world, "--patterns") == 1
    run(world, "--patterns", "--apply")
    assert stray not in f.read_text()


def test_list_sources_prints_names_not_values(world, capsys):
    tmp, env, d = world
    assert run(world, "--list-sources") == 0
    out = capsys.readouterr().out
    assert "REAL_API_KEY" in out and KEY not in out and "SHORT_KEY" not in out


def test_symlinks_are_not_followed(world):
    tmp, env, d = world
    real = tmp / "elsewhere.txt"
    real.write_text(KEY)
    (d / "link.txt").symlink_to(real)
    assert run(world) == 0
    assert real.read_text() == KEY


def _git(tmp, *args):
    subprocess.run(["git", *args], cwd=tmp, check=True, capture_output=True)


def test_staged_mode_blocks_a_added_secret_and_passes_clean_diff(world, capsys):
    tmp, env, d = world
    _git(tmp, "init", "-q")
    clean = tmp / "ok.sh"
    clean.write_text("echo hello\n")
    _git(tmp, "add", "ok.sh")
    args = ["--staged", "--patterns", "--env", str(env), "--project", str(tmp), "--home", str(tmp)]
    assert ss.main(args) == 0
    bad = tmp / "bad.sh"
    bad.write_text("curl -H 'X-Key: " + KEY + "'\n")
    _git(tmp, "add", "bad.sh")
    assert ss.main(args) == 1
    out = capsys.readouterr().out
    assert "bad.sh:1" in out and "REAL_API_KEY" in out and KEY not in out


def test_staged_mode_catches_a_key_shape_not_in_env(world, capsys):
    tmp, env, d = world
    _git(tmp, "init", "-q")
    f = tmp / "cfg.txt"
    f.write_text("token = sk-or-v1-" + "a" * 40 + "\n")
    _git(tmp, "add", "cfg.txt")
    assert ss.main(["--staged", "--patterns", "--env", str(env), "--project", str(tmp), "--home", str(tmp)]) == 1


def test_also_tracked_scans_the_project_given_not_the_script_repo(world, capsys):
    # Found by the LG-7 probe (2026-12-20): tracked_hits always scanned the repo holding the script and ignored --project.
    tmp, env, d = world
    _git(tmp, "init", "-q")
    f = tmp / "cfg.sh"
    f.write_text("export K=" + KEY + "\n")
    _git(tmp, "add", "cfg.sh")
    code = ss.main(["--also-tracked", "--no-default-locations", "--env", str(env), "--project", str(tmp), "--home", str(tmp)])
    out = capsys.readouterr().out
    assert code == 1 and "TRACKED" in out and "cfg.sh" in out and KEY not in out


def test_also_tracked_with_patterns_finds_a_key_shape_not_in_env(world, capsys):
    # Code review 2026-12-20: --also-tracked ignored --patterns, so in CI (no .env) the tracked-file check scanned nothing.
    tmp, env, d = world
    env.write_text("")
    _git(tmp, "init", "-q")
    shape = "sk-or-v1-" + "a1b2c3d4" * 5
    (tmp / "notes.md").write_text("token " + shape + "\n")
    _git(tmp, "add", "notes.md")
    args = ["--also-tracked", "--no-default-locations", "--env", str(env), "--project", str(tmp), "--home", str(tmp)]
    assert ss.main(args) == 2                       # no env secrets and no --patterns: nothing to look for
    code = ss.main(args + ["--patterns"])
    out = capsys.readouterr().out
    assert code == 1 and "notes.md" in out and shape not in out


def test_staged_line_starting_with_plus_plus_is_still_scanned(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / "a.txt").write_text("base\n")
    subprocess.run(["git", "add", "a.txt"], cwd=tmp_path)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false", "commit", "-qm", "b"], cwd=tmp_path)
    (tmp_path / "a.txt").write_text("base\n++" + KEY + "\nafter\n" + KEY + "\n")
    subprocess.run(["git", "add", "a.txt"], cwd=tmp_path)
    hits = ss.staged_hits([("K", KEY.encode())], [], tmp_path)
    assert [h[1] for h in hits] == [2, 4]
