"""Bake-off: my leak detection versus Betterleaks, on fake secrets only (Entry 332).
Every secret here is generated from a fixed seed, is not a real credential, and is never printed.
Run:  env -i PATH="$PATH" HOME="$HOME" PYTHONPATH=. .venv/bin/python scripts/leakguard/bakeoff.py --bl /path/to/betterleaks
Betterleaks runs inside an empty network namespace (unshare -rn), so nothing can leave the machine.
"""
import argparse, base64, json, random, re, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agentic import redact  # noqa: E402

A = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
def make_secrets(rng):
    r = lambda n, al=A: "".join(rng.choice(al) for _ in range(n))
    pw = lambda: r(6) + "#" + r(6) + "!" + r(4)  # 18 characters: above the 16-character floor, so the registered-value column tests redaction, not the floor
    return [
        ("K1 github-token shape", "known", "ghp_" + r(36)),
        ("K2 anthropic-key shape", "known", "sk-ant-api03-" + r(93, A + "_-") + "AA"),
        ("K3 openrouter-key shape", "known", "sk-or-v1-" + r(64, "0123456789abcdef")),
        ("K4 aws-access-key shape", "known", "AKIA" + r(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")),
        ("K5 slack-bot-token shape", "known", "xoxb-" + r(10, "0123456789") + "-" + r(12, "0123456789") + "-" + r(24)),
        ("K6 own decoy shape", "known", "tadc" + r(48, "0123456789abcdef")),
        ("U1 password in diagram label", "unknown", pw()),
        ("U2 yaml password field", "unknown", pw()),
        ("U3 json name/value pair", "unknown", pw()),
        ("U4 bare token in prose", "unknown", r(40)),
        ("U5 bearer header in a curl", "unknown", r(32, "0123456789abcdef")),
        ("U6 password in a connection url", "unknown", r(18)),
        ("U7 password in a sentence", "unknown", pw()),
        ("U8 short password, under the floor", "short", r(5) + "#" + r(6)),  # 12 characters: a deliberate probe of the 16-character floor
    ]

def carrier(tag, s, form):
    """Text that holds the secret. Returns (text, needles): strings that must be gone if the secret was caught."""
    key = tag.split()[0]
    pct = "".join("%%%02X" % b for b in s.encode())
    b64 = base64.b64encode(s.encode()).decode()
    h = len(s) // 2
    if form == "plain":
        v, needles = s, [s]
    elif form == "base64":
        v, needles = b64, [b64]
    elif form == "percent":
        v, needles = pct, [pct]
    elif form == "split":
        v, needles = s[:h] + "\\\n" + s[h:], [s[:h], s[h:]]
    else:  # plain secret with an allow marker on the same line
        v, needles = s, [s]
    tail = "  # betterleaks:allow" if form == "allow-marker" else ""
    ctx = {
        "U1": 'graph LR\n  A[Web] --> DB["RDS Database (admin pw %s)"]%s\n',
        "U2": "database:\n  host: db.internal\n  db_password: \"%s\"%s\n",
        "U3": '{"name": "DB_PASSWORD", "value": "%s"}%s\n',
        "U4": "Please use this one for the job: %s%s\n",
        "U5": "curl -H 'Authorization: Bearer %s' https://api.internal/v1/items%s\n",
        "U6": "DATABASE_URL=postgres://admin:%s@db.internal:5432/app%s\n",
        "U7": "The admin password for the staging box is %s.%s\n",
        "U8": "database:\n  db_password: \"%s\"%s\n",
    }.get(key, "export SERVICE_CREDENTIAL=%s%s\n")
    if form == "base64":
        return "echo %s | base64 -d | tee /tmp/x%s\n" % (v, tail), needles
    if form == "percent":
        return "curl 'https://svc.internal/cb?t=%s'%s\n" % (v, tail), needles
    return ctx % (v, tail), needles

FORMS = ["plain", "base64", "percent", "split", "allow-marker"]
SHORT = {"mine, shape only": "mine-shape", "mine, value registered": "mine-value", "mine, flag only": "mine-flag", "betterleaks redact": "bl-redact", "betterleaks scan": "bl-scan", "betterleaks scan, no allow markers": "bl-noallow", "betterleaks scan, decode off": "bl-nodecode"}


def _short(e):
    return SHORT.get(e, e[:14])


ENGINES = ["mine, shape only", "mine, value registered", "mine, flag only", "betterleaks redact", "betterleaks scan", "betterleaks scan, no allow markers", "betterleaks scan, decode off"]

def bl_json(bl, args):
    out = Path(tempfile.mkdtemp()) / "o.jsonl"
    subprocess.run(["unshare", "-rn", bl] + args + ["--redact", "--no-banner", "-s", "-o", str(out)], capture_output=True, text=True)
    paths, state = set(), None
    if out.exists():
        for ln in out.read_text().splitlines():
            try:
                j = json.loads(ln)
            except ValueError:
                continue
            if j.get("finding"):
                paths.add(j["finding"]["location"]["path"])
            elif j.get("scan"):
                state = j["scan"].get("state")
    if state != "complete":
        raise SystemExit("a betterleaks scan did not complete (%r): the table would be wrong" % state)
    return paths

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--bl", required=True); ap.add_argument("--out", default=str(ROOT / "docs/leakguard/bakeoff_corpus.json"))
    a = ap.parse_args()
    rng = random.Random(50)
    secrets = make_secrets(rng)
    work = Path(tempfile.mkdtemp(prefix="bakeoff_")); corp = work / "corpus"; corp.mkdir()
    empty = work / "empty.env"; empty.write_text("")
    cases = []
    for tag, kind, s in secrets:
        for form in FORMS:
            text, needles = carrier(tag, s, form)
            fn = "%s_%s.txt" % (tag.split()[0], form)
            (corp / fn).write_text(text)
            cases.append(dict(tag=tag, kind=kind, form=form, file=fn, text=text, needles=needles, secret=s))
    # Betterleaks, one scan per setting
    scans = {
        "betterleaks scan": bl_json(a.bl, ["fs", str(corp)]),
        "betterleaks scan, no allow markers": bl_json(a.bl, ["fs", str(corp), "--no-allow-signatures"]),
        "betterleaks scan, decode off": bl_json(a.bl, ["fs", str(corp), "--max-decode-depth=0"]),
    }
    for c in cases:
        res = {}
        redact.configure(env_files=[str(empty)], extra_values=[])
        out, _ = redact.redact_text(c["text"]); res["mine, shape only"] = not any(n in out for n in c["needles"])
        redact.configure(env_files=[str(empty)], extra_values=[("CASE", c["secret"])])
        out, _ = redact.redact_text(c["text"]); res["mine, value registered"] = not any(n in out for n in c["needles"])
        redact.configure(env_files=[str(empty)], extra_values=[])
        res["mine, flag only"] = bool(redact.suspicious(c["text"]))
        p = subprocess.run(["unshare", "-rn", a.bl, "redact", str(corp / c["file"])], capture_output=True, text=True)
        res["betterleaks redact"] = p.returncode == 0 and not any(n in p.stdout for n in c["needles"])
        for k, paths in scans.items():
            res[k] = any(pp.endswith(c["file"]) for pp in paths)
        c["res"] = res
    # summary tables
    def table(group):
        rows = {}
        for c in cases:
            if group(c) is None:
                continue
            rows.setdefault(group(c), {e: [0, 0] for e in ENGINES})
            for e in ENGINES:
                rows[group(c)][e][0] += int(c["res"][e]); rows[group(c)][e][1] += 1
        return rows
    by_kind = table(lambda c: c["kind"] + "-shape, plain" if c["form"] == "plain" else None)
    by_form = table(lambda c: c["form"] if c["kind"] != "short" else None)
    by_short = table(lambda c: "short, " + c["form"] if c["kind"] == "short" else None)
    by_tag = table(lambda c: c["tag"])
    for title, t in (("The 12-character secret", by_short), ("By secret kind (plain form)", by_kind), ("By form (13 secrets; the short one is a separate row)", by_form), ("By secret", by_tag)):
        print("\n" + title)
        print("%-34s" % "" + " ".join("%-14s" % _short(e) for e in ENGINES))
        for k, v in t.items():
            print("%-34s" % k + " ".join("%-12s" % ("%d/%d" % tuple(v[e])) for e in ENGINES))
    for c in cases:
        c.pop("secret"); c.pop("text"); c.pop("needles")
    Path(a.out).write_text(json.dumps({"seed": 50, "betterleaks": "2.0.3", "engines": ENGINES, "by_kind": by_kind, "by_form": by_form, "by_short": by_short, "by_tag": by_tag, "cases": cases}, indent=1))
    print("\nwrote", a.out)

if __name__ == "__main__":
    main()
