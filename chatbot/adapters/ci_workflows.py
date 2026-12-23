"""CI-1: derive the CI/CD flags read by DETECT-SCT-008..011 from a crawled repository.

Deterministic, no model, no network. Reads `.github/workflows/*.yml` and, for OIDC trust, any IaC file in the
repo; optional `settings` carries what a repo does not hold (runner groups, branch protection) as the
GitHub REST API returns it. Each flag is True, False or None:

  True   the weakness is shown by evidence (file and line, or a settings value)
  False  the checked place was read and the weakness is not there
  None   could not be checked (the evidence lives outside the repo); the rule must not fire and
         the reason is listed in `not_assessed` (Principle 4: uncertainty stays visible)

False means "this pattern was not found", not "safe": repo content is attacker-influenced, and the text
patterns are evasion-sensitive (the reported attacker changed `toJSON` to `tojson` in one commit; matching
is case-insensitive and whitespace-tolerant, but a new spelling can still slip past). Evidence carries file,
line and a fixed description, never raw repo text, so it cannot carry an injection into a prompt.

Source of the rules: SafeDep "ARTEX in the wild" (2026-12-16), single vendor, unverified by TA (Entry 322).

    python3 -m chatbot.adapters.ci_workflows <repo_dir> [settings.json]
"""
from __future__ import annotations

import json
import logging
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

FLAG_RUNNER = "ci_self_hosted_runner_unscoped"        # DETECT-SCT-008
FLAG_SECRETS = "ci_workflow_secret_exposure"          # DETECT-SCT-009
FLAG_OIDC = "ci_oidc_trust_unscoped"                  # DETECT-SCT-010
FLAG_REVIEW = "ci_workflow_change_unreviewed"         # DETECT-SCT-011
FLAGS = (FLAG_RUNNER, FLAG_SECRETS, FLAG_OIDC, FLAG_REVIEW)

MAX_FILES = 200
MAX_BYTES = 512 * 1024
_UNTRUSTED_TRIGGERS = {"pull_request", "pull_request_target", "issue_comment", "issues", "fork", "discussion_comment"}
_IAC_SUFFIXES = {".tf", ".hcl", ".json", ".yaml", ".yml", ".tpl"}
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".terraform", "dist", "build"}
_TOJSON = re.compile(r"tojson\s*\(\s*secrets\s*\)", re.I)
_SUB_KEY = re.compile(r"(?:githubusercontent\.com:sub|\}:sub(?=[\"']))[\"']?\s*[:=]\s*(\[[^\]]*\]|\"[^\"\n]*\"|'[^'\n]*'|[^\s,]+)", re.I)
_SUB_VAL = re.compile(r"repo:[^\"'\s,\]]+|(?<![\w*])\*(?![\w*])")
_SCOPED_SUB = re.compile(r"^repo:[^/*:\s]+/[^/*:\s]+:(ref:refs/(heads|tags)/[^*\s]+|environment:[^*\s]+)$")
# the second form is an interpolated provider url: "${...url}:sub"
_SUB_REF = re.compile(r"githubusercontent\.com:sub(?![A-Za-z0-9_])|\}:sub(?=[\"'])", re.I)
# aws_iam_policy_document form: condition { variable = "...:sub"  values = [...] }, in either order
_CONDITION = re.compile(r"\bcondition\s*\{((?:[^{}]|\$\{[^{}]*\})*)\}")
_COND_VALUES = re.compile(r"\bvalues\s*=\s*(\[[^\]]*\]|[^\n]+)")
_STR = r"(?:\"[^\"\n]*\"|'[^'\n]*')"
_LITERAL = re.compile(_STR)
# the only forms that can be read in full: a string, a list of strings, or a bare YAML scalar
_ALL_LITERAL = re.compile(r"\[\s*(?:S\s*(?:,\s*S\s*)*,?\s*)?\]|S|(?:repo:|\*)[^\s,\[\]()?]*".replace("S", _STR))
# comments, matched only outside strings; "org/*" is not one, so a marker must start a line or follow a separator
_KEEP = r"(\"(?:\\.|[^\"\\\n])*\"|'[^'\n]*')|(?<![^\s,\[\]{}()])"
_HCL_COMMENT = re.compile(_KEEP + r"(?:(?:#|//)[^\n]*|/\*.*?\*/)", re.S)
_HASH_COMMENT = re.compile(_KEEP + r"#[^\n]*")     # YAML and templates: "/*" and "//" are ordinary text there
_HOSTED = re.compile(r"(ubuntu|windows|macos)-(latest|slim|\d+(\.\d+)?)(-(arm|large|xlarge|intel|vs\d+))?")
_SAFE_TEXT = re.compile(r"[^A-Za-z0-9:/*_.\-]")


@dataclass
class CIFlags:
    flags: dict[str, Optional[bool]] = field(default_factory=lambda: {f: None for f in FLAGS})
    evidence: list[dict] = field(default_factory=list)
    not_assessed: dict[str, str] = field(default_factory=dict)
    workflows: int = 0

    def arch_metadata(self) -> dict[str, Any]:
        """Only decided flags. None is left out so a rule on == true cannot fire on a guess."""
        out: dict[str, Any] = {k: v for k, v in self.flags.items() if isinstance(v, bool)}
        if self.not_assessed:
            out["ci_not_assessed"] = sorted(self.not_assessed)
        return out

    def as_dict(self) -> dict:
        return {"flags": dict(self.flags), "evidence": list(self.evidence),
                "not_assessed": dict(self.not_assessed), "workflows": self.workflows}


def _files(root: Path, suffixes: Optional[set] = None) -> list[Path]:
    return _files_cap(root, suffixes)[0]


def _files_cap(root: Path, suffixes: Optional[set] = None) -> "tuple[list[Path], bool]":
    """(files, truncated). truncated is True when the MAX_FILES cap stopped the walk with directories left unread:
    a result drawn from a truncated walk cannot say 'not found' (code review 2026-12-20, CI-3)."""
    out: list[Path] = []
    root_r = root.resolve()
    stack = [root]
    while stack and len(out) < MAX_FILES:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.is_symlink():
                continue                                    # never follow a link out of the repo
            if e.is_dir():
                if e.name not in _SKIP_DIRS:
                    stack.append(e)
            elif e.is_file() and (suffixes is None or e.suffix in suffixes):
                try:
                    if e.stat().st_size <= MAX_BYTES and root_r in e.resolve().parents:
                        out.append(e)
                except OSError:
                    continue
    return out, bool(stack) and len(out) >= MAX_FILES


def _jobs(doc: Any) -> dict:
    """The jobs mapping, or {} when the workflow has none or something else (never raises on odd input)."""
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    return jobs if isinstance(jobs, dict) else {}


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _line_of(text: str, pattern: "re.Pattern|str") -> int:
    rx = pattern if hasattr(pattern, "search") else re.compile(re.escape(pattern))
    for i, line in enumerate(text.splitlines(), 1):
        if not line.lstrip().startswith("#") and rx.search(line):
            return i
    return 0


def _workflows(root: Path) -> list[tuple[Path, str, Any]]:
    import yaml
    wf_dir = root / ".github" / "workflows"
    out = []
    if wf_dir.is_dir():
        for p in _files(wf_dir, {".yml", ".yaml"}):
            text = _read(p)
            try:
                doc = yaml.safe_load(text)
            except yaml.YAMLError:
                doc = None
            out.append((p, text, doc if isinstance(doc, dict) else None))
    return out


def _triggers(doc: dict) -> set[str]:
    on = doc.get("on", doc.get(True))                       # PyYAML reads a bare "on" as True
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def _labels(runs_on: Any) -> list[str]:
    if isinstance(runs_on, str):
        return [runs_on]
    if isinstance(runs_on, list):
        return [str(x) for x in runs_on]
    if isinstance(runs_on, dict):
        lab = runs_on.get("labels")
        if isinstance(lab, list):
            return [str(x) for x in lab]
        return [] if lab is None else [str(lab)]
    return []


def _hosted_only(runs_on: Any) -> bool:
    """True only when every label is a GitHub-hosted image name: a custom label or an expression may be anyone's machine."""
    labs = _labels(runs_on)
    return bool(labs) and all(_HOSTED.fullmatch(x.strip().lower()) for x in labs)


def _without_comments(text: str, suffix: str) -> str:
    """Comments blanked out; offsets and line numbers are unchanged."""
    if suffix == ".json":                                           # JSON has no comments
        return text
    rx = _HCL_COMMENT if suffix in (".tf", ".hcl") else _HASH_COMMENT
    return rx.sub(lambda m: m.group(1) or re.sub(r"[^\n]", " ", m.group(0)), text)


def _subjects_in(text: str, suffix: str = ".tf") -> "tuple[list[tuple[int, str]], bool]":
    """([(line, subject)], unresolved). unresolved: the file constrains :sub somewhere this reader cannot fully read."""
    text = _without_comments(text, suffix)
    found: list[tuple[int, str]] = []
    read_at: set[int] = set()                                   # offsets of :sub references that were understood
    unresolved = False

    def take(value: str, at: int, tail: str, interpolated: bool) -> None:
        nonlocal unresolved
        whole = bool(_ALL_LITERAL.fullmatch(value)) and not (tail and tail[0] not in ",}])")
        literals = [x[1:-1] for x in _LITERAL.findall(value)]
        if interpolated and whole and literals and not any(x == "*" or x.startswith("repo:") for x in literals):
            return                                              # another provider (Kubernetes, GitLab), not GitHub
        line = text.count("\n", 0, at) + 1
        subs = _SUB_VAL.findall(value)
        # a variable, a function call, a conditional or a value built at apply time: part of it cannot be read
        if not subs or "${" in value or not whole:
            unresolved = True
        found.extend((line, _SAFE_TEXT.sub("", v)[:120]) for v in subs)

    def rest_of_line(s: str, end: int) -> str:
        return s[end:].split("\n", 1)[0].strip()

    for block in _CONDITION.finditer(text):
        body = block.group(1)
        ref = _SUB_REF.search(body)
        if not ref:
            continue
        read_at.add(block.start(1) + ref.start())
        values = _COND_VALUES.search(body)
        if values:
            take(values.group(1).strip(), block.start(), rest_of_line(body, values.end(1)), ref.group(0).startswith("}"))
        else:
            unresolved = True
    for m in _SUB_KEY.finditer(text):
        ref = _SUB_REF.search(text, m.start())
        read_at.add(ref.start())
        take(m.group(1), m.start(), rest_of_line(text, m.end(1)), ref.group(0).startswith("}"))
    for ref in _SUB_REF.finditer(text):
        if ref.start() not in read_at:
            unresolved = True
    return found, unresolved


def derive_ci_flags(root: Path, settings: Optional[dict] = None) -> CIFlags:
    """Derive the four flags for the repository at `root`. Never raises on odd input."""
    root = Path(root)
    res = CIFlags()
    wfs = _workflows(root)
    res.workflows = len(wfs)
    rel = lambda p: str(p.relative_to(root))                 # noqa: E731
    wf_trunc = _files_cap(root / ".github" / "workflows", {".yml", ".yaml"})[1] if (root / ".github" / "workflows").is_dir() else False
    unparsed = [rel(p) for p, _t, d in wfs if not d]         # YAML error or not a mapping: its jobs were not read
    undecided: list[str] = []                                # runs-on given as an expression or a group: not resolvable here
    if not wfs:
        for f in FLAGS:
            res.not_assessed[f] = "no GitHub workflows found in .github/workflows"
        return res
    settings = settings or {}

    # ── SCT-008 self-hosted runner scope ───────────────────────────────────────
    used, untrusted = [], False
    for p, text, doc in wfs:
        if not doc:
            continue
        trig = _triggers(doc)
        for jname, job in _jobs(doc).items():
            if not isinstance(job, dict):
                continue
            labs = [l.lower() for l in _labels(job.get("runs-on"))]
            _ro = job.get("runs-on")
            _group = isinstance(_ro, dict) and "group" in _ro
            if "runs-on" in job and "self-hosted" not in labs and (_group or not _hosted_only(_ro)):
                undecided.append(rel(p))
            if "self-hosted" in labs:
                used.append((p, text))
                untrusted = untrusted or bool(trig & _UNTRUSTED_TRIGGERS)
                res.evidence.append({"flag": FLAG_RUNNER, "file": rel(p), "line": _line_of(text, re.compile(r"self-hosted", re.I)),
                                     "detail": "job runs on a self-hosted runner" + ("; workflow has an untrusted trigger" if trig & _UNTRUSTED_TRIGGERS else "")})
    groups = settings.get("runner_groups")
    if not used:
        res.flags[FLAG_RUNNER] = False
    elif settings.get("repo_private") is False:
        res.flags[FLAG_RUNNER] = True
        res.evidence.append({"flag": FLAG_RUNNER, "file": "settings", "line": 0, "detail": "repository is public and uses a self-hosted runner"})
    elif isinstance(groups, list) and any(isinstance(g, dict) and g.get("visibility") == "all" for g in groups):
        res.flags[FLAG_RUNNER] = True
        res.evidence.append({"flag": FLAG_RUNNER, "file": "settings", "line": 0, "detail": "a runner group is visible to all repositories"})
    elif isinstance(groups, list) or settings.get("repo_private") is True:
        res.flags[FLAG_RUNNER] = False
    else:
        res.not_assessed[FLAG_RUNNER] = "self-hosted runner in use; runner group scope and repository visibility are not in the repo (supply settings)"
    if res.flags[FLAG_RUNNER] is False and (unparsed or undecided or wf_trunc):
        res.flags[FLAG_RUNNER] = None                        # "no self-hosted runner" is not provable when a workflow was not read
        res.not_assessed[FLAG_RUNNER] = ("a workflow could not be read, or its runs-on is not a GitHub-hosted image name (custom label, "
                                         "expression or group), or the workflow file cap was reached: " + ", ".join(sorted(set(unparsed + undecided))[:5]))

    # ── SCT-009 workflow can reach all secrets ─────────────────────────────────
    hit = False
    for p, text, doc in wfs:
        for jname, job in _jobs(doc).items():
            if isinstance(job, dict) and str(job.get("secrets", "")).strip().lower() == "inherit":
                hit = True
                res.evidence.append({"flag": FLAG_SECRETS, "file": rel(p), "line": _line_of(text, re.compile(r"secrets:\s*inherit", re.I)),
                                     "detail": "reusable workflow called with secrets: inherit"})
        if _TOJSON.search(text):
            hit = True
            res.evidence.append({"flag": FLAG_SECRETS, "file": rel(p), "line": _line_of(text, _TOJSON),
                                 "detail": "workflow serialises the whole secrets context"})
    res.flags[FLAG_SECRETS] = hit
    if not hit and (unparsed or wf_trunc):
        res.flags[FLAG_SECRETS] = None
        res.not_assessed[FLAG_SECRETS] = "a workflow could not be parsed or the workflow file cap was reached: " + ", ".join(unparsed[:5])

    # ── SCT-010 OIDC trust scope ───────────────────────────────────────────────
    uses_oidc = False
    for p, text, doc in wfs:
        if re.search(r"id-token\s*:\s*write", text, re.I):
            uses_oidc = True
            res.evidence.append({"flag": FLAG_OIDC, "file": rel(p), "line": _line_of(text, re.compile(r"id-token\s*:\s*write", re.I)),
                                 "detail": "workflow requests an OIDC token (id-token: write)"})
    subjects: list[tuple[str, int, str]] = []
    unresolved: list[str] = []
    iac_files, iac_trunc = _files_cap(root, _IAC_SUFFIXES)
    for p in iac_files:
        if ".github" in p.relative_to(root).parts:
            continue
        text = _read(p)
        if "githubusercontent.com" not in text and not _SUB_REF.search(text):
            continue
        found, unclear = _subjects_in(text, p.suffix)
        subjects.extend((rel(p), line, v) for line, v in found)
        if unclear:
            unresolved.append(rel(p))
    for s in settings.get("oidc_subjects") or []:
        subjects.append(("settings", 0, _SAFE_TEXT.sub("", str(s))[:120]))
    bad = [s for s in subjects if not _SCOPED_SUB.match(s[2])]
    for f, line, v in bad:
        res.evidence.append({"flag": FLAG_OIDC, "file": f, "line": line, "detail": f"trust subject {v!r} is not one repository plus one branch or environment"})
    if bad:
        res.flags[FLAG_OIDC] = True
    elif iac_trunc or wf_trunc:
        res.not_assessed[FLAG_OIDC] = f"file cap ({MAX_FILES}) reached before every file was read: absence of a wildcard trust policy is not proven"
    elif unresolved:
        res.not_assessed[FLAG_OIDC] = "a trust subject could not be read (variable, interpolation or unknown form): " + ", ".join(unresolved[:5])
    elif subjects:
        res.flags[FLAG_OIDC] = False
    elif uses_oidc:
        res.not_assessed[FLAG_OIDC] = "workflows request OIDC tokens; the cloud trust policy is not in the repo (supply settings.oidc_subjects)"
    else:
        res.flags[FLAG_OIDC] = False

    # ── SCT-011 workflow files changeable without review ──────────────────────
    if "branch_protection" in settings:
        bp = settings["branch_protection"] or {}
        rv = bp.get("required_pull_request_reviews") if isinstance(bp, dict) else None
        try:
            n = int((rv or {}).get("required_approving_review_count", 0)) if isinstance(rv, dict) else 0
        except (TypeError, ValueError):
            n = None
        if n is None:
            res.not_assessed[FLAG_REVIEW] = "required_approving_review_count is not a number"
        elif rv and n >= 1:
            res.flags[FLAG_REVIEW] = False
        else:
            res.flags[FLAG_REVIEW] = True
            res.evidence.append({"flag": FLAG_REVIEW, "file": "settings", "line": 0,
                                 "detail": "default branch has no required pull request review" if not rv else "required approvals is 0"})
    else:
        res.not_assessed[FLAG_REVIEW] = "branch protection is a repository setting, not a file (supply settings.branch_protection)"
    return res


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    settings = json.loads(Path(argv[1]).read_text()) if len(argv) > 1 else None
    print(json.dumps(derive_ci_flags(Path(argv[0]), settings).as_dict(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
