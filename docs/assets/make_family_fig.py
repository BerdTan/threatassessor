#!/usr/bin/env python3
"""Draw docs/assets/ta_family.png, the one-glance TAfamily picture in README.md.

Plain words on purpose: member names and links live in docs/FAMILY.yaml.
Fails if the branches drawn here no longer match the registry.
Run from the repo root: python3 docs/assets/make_family_fig.py
"""
from pathlib import Path

import yaml
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]

CARDS = [  # branch, headline, colour, lines
    ("Assess", "Find the gaps", "#2563eb", ["Threat model from a diagram", "Expert critics review it", "Gaps per component (early)"]),
    ("Guard", "Keep agents in limits", "#dc2626", ["Spend gate that fails closed", "Attack detection rules", "Secret leak checks"]),
    ("Prove", "Check our own claims", "#16a34a", ["Verify cited facts", "Open benchmark", "Re-score after each change"]),
    ("Act", "Do the work", "#7c3aed", ["Assess a whole repo", "Gate a pull request", "Serve other AI agents"]),
    ("Know", "Keep track", "#0d9488", ["Dashboard", "One registry of every part", "Why each choice was made"]),
    ("Grow", "Reach further", "#94a3b8", ["Packages others can use", "New family members", "(planned)"]),
]


def main() -> None:
    drawn = {c[0] for c in CARDS}
    listed = {b["name"] for b in yaml.safe_load((ROOT / "docs/FAMILY.yaml").read_text())["branches"]}
    if drawn != listed:
        raise SystemExit(f"figure and FAMILY.yaml disagree on branches: {sorted(drawn ^ listed)}")
    cards = "".join(
        f'<div class="c" style="border-top-color:{colour}"><small style="color:{colour}">{name}</small>'
        f'<h2>{head}</h2>' + "".join(f"<p>{x}</p>" for x in lines) + "</div>"
        for name, head, colour, lines in CARDS
    )
    html = (
        "<style>body{margin:0;background:#fff;font-family:system-ui,'Segoe UI',Arial,sans-serif;color:#0f172a}"
        "#f{width:1120px;padding:20px;display:grid;grid-template-columns:repeat(3,1fr);gap:16px}"
        ".c{border:1px solid #e2e8f0;border-top:7px solid;border-radius:10px;padding:16px 20px;background:#f8fafc}"
        "small{font-size:17px;font-weight:700;text-transform:uppercase;letter-spacing:.08em}"
        "h2{margin:4px 0 10px;font-size:27px}p{margin:5px 0;font-size:20px;color:#334155}</style>"
        f'<div id="f">{cards}</div>'
    )
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(device_scale_factor=2)
        page.set_content(html)
        page.locator("#f").screenshot(path=str(ROOT / "docs/assets/ta_family.png"))
        browser.close()


if __name__ == "__main__":
    main()
