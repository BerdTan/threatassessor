"""Gaps the Betterleaks bake-off measured (Entry 332, LG-10). Every value here is fake and built at run time."""
import base64
import importlib.util
from pathlib import Path
from urllib.parse import quote

import pytest

from agentic import redact

ROOT = Path(__file__).resolve().parents[2]
PW = "Fake#" + "pw!7Qz"                      # 11 characters: under the general 16-character floor
VALUE = "Zq9/" + "fake+value&" + "0123456789abcdef"


@pytest.fixture(autouse=True)
def _cfg(tmp_path, monkeypatch):
    monkeypatch.delenv("TA_REDACT", raising=False)
    env = tmp_path / ".env"
    env.write_text(f"DB_PASSWORD={PW}\nAPI_KEY_X_KEY={VALUE}\nADMIN_PASSWORD=password\nSHORT_KEY=Ab1!Ab1!Ab1\n")
    redact.configure(env_files=[env])
    yield env
    redact.configure(env_files=None)


def clean(text):
    return redact.redact_text(text)[0]


def test_short_password_is_registered_but_a_plain_word_and_a_short_key_are_not():
    assert PW not in clean("login " + PW)
    assert clean("reset your password") == "reset your password"
    assert clean("Ab1!Ab1!Ab1") == "Ab1!Ab1!Ab1"


@pytest.mark.parametrize("prefix", ["", "a", "ab", "user:"])
def test_base64_copy_at_any_alignment(prefix):
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        blob = enc((prefix + VALUE + "\n").encode()).decode()
        out = clean("Authorization: " + blob)
        assert out != "Authorization: " + blob and "[REDACTED:API_KEY_X_KEY]" in out


def test_percent_encoded_copies():
    every = "".join("%%%02X" % b for b in VALUE.encode())
    for form in (quote(VALUE, safe=""), quote(VALUE), every, every.lower()):
        assert form not in clean("https://x/cb?t=" + form), form


@pytest.mark.parametrize("sep", ["\n", "\\\n", "\n    ", "\r\n"])
def test_value_split_over_lines(sep):
    for cut in (2, len(VALUE) // 2, len(VALUE) - 2):
        out = clean("a: " + VALUE[:cut] + sep + VALUE[cut:] + "\nnext line")
        assert "[REDACTED:API_KEY_X_KEY]" in out and out.endswith("\nnext line")
        assert VALUE[:cut] + sep + VALUE[cut:] not in out


def test_new_key_shapes():
    bot = "xox" + "b-" + "1234567890-123456789012-" + "a1B2" * 6
    decoy = "tad" + "c" + "0f" * 24
    assert bot not in clean(bot) and decoy not in clean(decoy)


def test_scrub_skill_uses_the_same_rules(_cfg):
    spec = importlib.util.spec_from_file_location("ss", ROOT / ".claude/skills/secret-scrub/scripts/secret_scrub.py")
    ss = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ss)
    needles = {v for _, v in ss.collect_secrets(ss.load_policy(), [_cfg], [])}
    assert PW.encode() in needles and b"password" not in needles
    assert quote(VALUE, safe="").encode() in needles


@pytest.mark.parametrize("word", ["Password", "Postgres", "db_password", "My-Secret.Word"])
def test_a_word_with_capitals_or_separators_is_not_a_password(tmp_path, word):
    env = tmp_path / "w.env"
    env.write_text(f"DB_PASSWORD={word}\n")
    redact.configure(env_files=[env])
    assert clean(f"the {word} field") == f"the {word} field"


@pytest.mark.parametrize("sep", ["\n ", " \n", " \\\n  ", "\r\n"])
def test_passphrase_wrapped_at_a_space(tmp_path, sep):
    phrase = "Correct Horse " + "9 Battery Staple"
    env = tmp_path / "p.env"
    env.write_text(f'DB_PASSPHRASE="{phrase}"\n')
    redact.configure(env_files=[env])
    for i in (i for i, c in enumerate(phrase) if c == " "):
        out = clean("a: " + phrase[:i] + sep + phrase[i + 1:])
        assert out == "a: [REDACTED:DB_PASSPHRASE]", repr(out)


def test_base64_of_exactly_the_value_leaves_no_tail():
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        for extra in ("", "x", "xy"):
            out = clean("t=" + enc((VALUE + extra).encode()[:len(VALUE)]).decode())
            assert out == "t=[REDACTED:API_KEY_X_KEY]", out


@pytest.mark.parametrize("pw,registered", [("kQzW" + "mPfHrTnb", True), ("xq-Vb." + "mT_rz", True),
                                           ("PostgreSQL", False), ("MySecretWord", False)])
def test_mixed_case_password_without_digits_or_symbols(tmp_path, pw, registered):
    env = tmp_path / "c.env"
    env.write_text(f"DB_PASSWORD={pw}\n")
    redact.configure(env_files=[env])
    assert (pw not in clean("x " + pw)) is registered
