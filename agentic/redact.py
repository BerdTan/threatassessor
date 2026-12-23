"""Redaction of live secrets from text that leaves the process (LG-4, LG-5; Entry 329).

Two exits use it: the model call (agentic/llm_client.py::_call_litellm) and the export bundle
(chatbot/modules/ta_exporter.py::build_export). A value is a secret when it comes from an env file or the process
environment under a secret-looking NAME, or when it matches a key shape in policies/secret_scrub.yaml. Rules live in
that policy file, shared with the secret-scrub skill. Values are never logged; only counts and labels are.

Fails closed: if the rules cannot be loaded or applied, the call raises instead of passing text through.
TA_REDACT=0 switches it off (for the probe's "before" run and for debugging only).
"""
from __future__ import annotations

import base64
import fnmatch
import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Iterable, List, Optional, Tuple
from urllib.parse import quote

import yaml

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "policies" / "secret_scrub.yaml"
MARK = "[REDACTED:{}]"

_state: dict = {"env_files": None, "extra": [], "sig": None, "values": [], "shapes": []}


class RedactionError(RuntimeError):
    """The redaction rules could not be applied; the text must not be sent."""


def enabled() -> bool:
    return os.environ.get("TA_REDACT", "1") != "0"


def configure(env_files: Optional[Iterable[str]] = None, extra_values: Iterable[Tuple[str, str]] = ()) -> None:
    """Override the env files read (default: <repo>/.env) and add (label, value) pairs. For tests and the probe."""
    _state["env_files"] = [Path(p) for p in env_files] if env_files is not None else None
    _state["extra"] = [(str(n), str(v)) for n, v in extra_values]
    _state["sig"] = None


def _policy() -> dict:
    """The policy, parsed again only when the file changes (a parse per string cost about 4 ms each; Entry 332 review)."""
    try:
        st = POLICY_PATH.stat()
        key = (st.st_mtime_ns, st.st_size)
        if _state.get("pol_key") != key:
            _state["pol"] = yaml.safe_load(POLICY_PATH.read_text()) or {}
            _state["pol_key"] = key
        return _state["pol"]
    except (OSError, yaml.YAMLError) as exc:
        _state["pol_key"] = None
        raise RedactionError(f"secret policy unreadable: {type(exc).__name__}") from exc


def _parse_env(path: Path) -> list:
    """[(name, value)] for every assignment. A name defined twice yields both: the shadowed value is still a secret."""
    out = []
    try:
        for line in path.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.replace("export ", "").strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            else:
                v = re.split(r"\s+#", v)[0].strip()   # inline comment (same rule as secret_scrub.parse_env_all)
            if k:
                out.append((k, v))
    except OSError:
        pass
    return out


_WRAP = r"\\?\r?\n[ \t]*"                       # a line break, with or without a shell continuation
_BREAK = rf"(?:{_WRAP})?"                     # ... inside a value
_SPACE = rf"(?:[ \t]*{_WRAP}| )"              # a space in a value may be where the line was wrapped
_SQUEEZE = re.compile(r"\\?\r?\n|[ \t]")
_PASSWORD_NAMES = ("*_PASSWORD", "*_PASSPHRASE")


def _random_case(value: str) -> bool:
    """Both cases, in pieces too short to be words: "kQzWmPfHr" yes; "Password", "PostgreSQL", "MySecretWord" no."""
    letters = re.sub(r"[^A-Za-z]", "", value)
    if not (re.search(r"[a-z]", letters) and re.search(r"[A-Z]", letters)):
        return False
    return len(letters) / len(re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", letters)) < 3


def registrable(name: str, value: str, pol: dict) -> bool:
    """Long enough to redact without shredding ordinary text. A password may be shorter than other secrets, but then it
    must mix two of letters, digits and symbols, or switch case in a way words do not. Word separators (- _ . space)
    are not symbols, so that a value like "Password" or "db_password" is not blanked everywhere (LG-10)."""
    if len(value) >= int(pol.get("min_secret_length", 16)):
        return True
    if not any(fnmatch.fnmatch(name.upper(), g) for g in _PASSWORD_NAMES):
        return False
    kinds = sum(bool(re.search(rx, value)) for rx in (r"[A-Za-z]", r"[0-9]", r"[^A-Za-z0-9\s_.\-]"))
    return len(value) >= int(pol.get("min_password_length", 8)) and (kinds >= 2 or _random_case(value))


def variants(value: str) -> set:
    """The forms a known value is matched in: plain, JSON and slash escaped, percent-encoded and base64."""
    raw = value.encode()
    out = {value, json.dumps(value)[1:-1], value.replace("/", "\\/")}
    if len(raw) < 8:
        return out
    every = "".join("%%%02X" % b for b in raw)
    out |= {quote(value, safe=""), quote(value), every, every.lower()}
    out |= {re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), v) for v in (quote(value, safe=""), quote(value))}
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        for skew in (0, 1, 2):                    # the value may start anywhere inside the encoded bytes
            text = encode(b"\0" * skew + raw).decode()
            start = (skew * 8 + 5) // 6
            out.add(text[start:(skew + len(raw)) * 8 // 6])   # only the characters the value alone decides
            out |= {text[start:], text[start:].rstrip("=")}   # value at the end of the data: leave no tail behind
    return out


def _signature(files: List[Path]) -> tuple:
    sig = []
    for f in files:
        try:
            st = f.stat()
            sig.append((str(f), st.st_mtime_ns, st.st_size))
        except OSError:
            sig.append((str(f), 0, 0))
    env_names = tuple(sorted(k for k in os.environ if k.endswith(("_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASSPHRASE"))))
    env_vals = tuple(hash((k, os.environ[k])) for k in env_names)   # a rotated value under the same name must be re-read
    return (tuple(sig), env_names, env_vals, tuple(_state["extra"]), _state["pol_key"])


def _load() -> None:
    pol = _policy()
    files = _state["env_files"] if _state["env_files"] is not None else [ROOT / ".env"]
    sig = _signature(files)
    if sig == _state["sig"]:
        return
    globs = list(pol.get("secret_name_globs", []))
    placeholders = [re.compile(p, re.I) for p in pol.get("placeholder_regexes", [])]
    found: dict = {}

    def take(name: str, value: str) -> None:
        if registrable(name, value, pol) and not any(p.search(value) for p in placeholders):
            found.setdefault(value, name)

    for f in files:
        for name, value in _parse_env(f):
            if any(fnmatch.fnmatch(name, g) for g in globs):
                take(name, value)
    for name, value in os.environ.items():
        if any(fnmatch.fnmatch(name, g) for g in globs):
            take(name, value)
    for name, value in _state["extra"]:
        take(name, value)
    values = []
    for value, name in found.items():
        for v in variants(value):
            values.append((v, name))
    values.sort(key=lambda t: -len(t[0]))
    try:
        shapes = [(re.compile(rx), label) for label, rx in (pol.get("patterns") or {}).items()]
    except re.error as exc:
        raise RedactionError("secret shape pattern invalid") from exc
    _state.update(values=values, shapes=shapes, sig=sig)


def _split_pattern(value: str) -> str:
    return _SPACE.join(_BREAK.join(map(re.escape, part)) for part in value.split(" "))


def redact_text(text: str) -> Tuple[str, List[str]]:
    """Return (clean text, labels of what was replaced). Labels are variable names or shape names, never values."""
    if not isinstance(text, str) or not text or not enabled():
        return text, []
    try:
        _load()
        labels: List[str] = []
        for value, name in _state["values"]:
            if value in text:
                text = text.replace(value, MARK.format(name))
                labels.append(name)
        if "\n" in text:                          # the same values again, broken over two or more lines
            squeezed = _SQUEEZE.sub("", text)
            for value, name in _state["values"]:
                if _SQUEEZE.sub("", value) in squeezed:       # cheap test before building the pattern
                    text, n = re.subn(_split_pattern(value), lambda _m, mark=MARK.format(name): mark, text)
                    if n:
                        labels.append(name)
                        squeezed = _SQUEEZE.sub("", text)
        for rx, label in _state["shapes"]:
            text, n = rx.subn(MARK.format(label), text)
            if n:
                labels.append(label)
        return text, labels
    except RedactionError:
        raise
    except Exception as exc:
        raise RedactionError(f"redaction failed: {type(exc).__name__}") from exc


def redact_obj(obj: Any) -> Tuple[Any, List[str]]:
    """Deep copy of a JSON-like object with every string value cleaned. Keys are left as they are."""
    labels: List[str] = []

    def walk(o: Any) -> Any:
        if isinstance(o, str):
            s, ls = redact_text(o)
            labels.extend(ls)
            return s
        if isinstance(o, dict):
            return {k: walk(v) for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v) for v in o]
        if isinstance(o, tuple):
            return tuple(walk(v) for v in o)
        return o

    return walk(obj), labels


def redact_messages(messages: Any) -> Any:
    """Clean chat messages: every field of each message dict goes to the provider (content, tool_calls, function_call, name), so all of it is cleaned."""
    if not enabled():
        return messages
    if not isinstance(messages, (list, tuple)):
        raise RedactionError("messages of an unsupported type; refusing to send it unredacted")
    labels: List[str] = []
    out = []
    for m in messages:
        if not isinstance(m, dict):
            for conv in ("model_dump", "dict"):   # pydantic / litellm Message objects
                if hasattr(m, conv):
                    m = getattr(m, conv)()
                    break
            else:
                raise RedactionError("a message of an unsupported type; refusing to send it unredacted")
        m, ls = redact_obj(m)
        labels.extend(ls)
        out.append(m)
    if labels:
        logger.warning("redact: %d secret value(s) removed from model input (%s)", len(labels), ", ".join(sorted(set(labels))))
    return out


# --- LG-8 (Entry 330): flag what redaction cannot know -------------------------------------------------------------
# Redaction only removes values it can see (env files, env vars, known key shapes). A password typed into a diagram
# label exists nowhere else. These two rules FLAG such text for a human; they never rewrite it (a guess that rewrites
# would corrupt real names), and they report kind and position, never the value.
import math

_ASSIGN = re.compile(r"(?i)(?:^|[^A-Za-z0-9])[\w.-]{0,40}?(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)['\"]?\s*[:=]\s*['\"]?([^\s'\",;]{8,})")
_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{32,}")
_PLACEHOLDER = re.compile(r"(?i)^(?:<|\{|\$|x{4,}|\*{4,}|(?:your|changeme|example|dummy|redacted|none|null|true|false)(?![A-Za-z]))")


def _entropy(s: str) -> float:
    n = len(s)
    return -sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s))


def suspicious(text: str) -> List[Tuple[str, int]]:
    """(kind, offset) for text that looks like a secret nobody told redaction about. Never returns the value."""
    found: List[Tuple[str, int]] = []
    for m in _ASSIGN.finditer(text or ""):
        if not _PLACEHOLDER.match(m.group(2)):
            found.append(("assignment", m.start(2)))
    for m in _TOKEN.finditer(text or ""):
        t = m.group(0)
        if any(c.isdigit() for c in t) and any(c.isalpha() for c in t) and _entropy(t) >= 4.3:
            found.append(("high-entropy", m.start()))
    return sorted(found, key=lambda x: x[1])
