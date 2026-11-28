"""
Scrapes the Singapore Government ICT&SS SSP control catalogs and writes JSON files to
chatbot/data/ssp/.

Produces three files:
  cybersecurity_catalog.json  — all controls from /control-catalog/cybersecurity/
  dss_catalog.json            — all controls from /control-catalog/dss/
  ssp_profiles.json           — which controls apply at which level per system profile

Usage:
  python scripts/ingest/scrape_ssp_catalog.py
  python scripts/ingest/scrape_ssp_catalog.py --output-dir path/to/ssp/

Run quarterly when the catalog is updated, or whenever new profiles are added.
"""

import json
import re
import sys
import time
import argparse
import logging
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    print("Install missing deps: pip install requests beautifulsoup4")
    sys.exit(1)

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger(__name__)

BASE = "https://info.standards.tech.gov.sg"
# Identify honestly: the site rejects the default python-requests agent but accepts a declared one.
USER_AGENT = "ThreatAssessor-catalog-refresh/1.0 (research; open-source security tooling)"
CYBER_CATEGORIES = ["ac", "as", "br", "cs", "ck", "dp", "dc", "ga", "hr", "is", "lm", "ns", "pm", "rs", "sc", "sd", "st"]
DSS_CATEGORIES   = ["bd", "pr", "tx", "tl", "uu", "wo", "wp", "wr", "wu"]

SSP_PROFILES = {
    "low_risk_cloud":              "/ssp/low-risk-cloud/",
    "low_risk_onprem":             "/ssp/low-risk-on-premises/",
    "medium_risk_cloud":           "/ssp/medium-risk-cloud/",
    "high_risk_cloud_cii":         "/ssp/high-risk-cloud/",
    "generative_ai":               "/ssp/gen-ai/",
    "digital_services_others":     "/ssp/dss-others/",
    "digital_services_high_impact": "/ssp/dss-high/",
    "sandbox":                     "/ssp/sandbox/",
}

CATEGORY_NAMES = {
    # Cybersecurity
    "ac": "Access Control", "as": "Application Security", "br": "Backup and Recovery",
    "cs": "Container Security", "ck": "Cryptography, Encryption & Key Management",
    "dp": "Data Protection", "dc": "Datacentre", "ga": "Generative AI",
    "hr": "Human Resource", "is": "Infrastructure Security",
    "lm": "Logging and Monitoring", "ns": "Network Security",
    "pm": "Security Programme Management", "rs": "Resiliency",
    "sc": "Software Supply Chain", "sd": "Secure Development", "st": "Security Testing",
    # DSS
    "bd": "Baseline Design Practices", "pr": "Performance and Reliability",
    "tx": "Transactions and Payments", "tl": "Trust and Legitimacy",
    "uu": "Understand Users", "wo": "WCAG: Operable", "wp": "WCAG: Perceivable",
    "wr": "WCAG: Robust", "wu": "WCAG: Understandable",
}


def _get(url: str, session: requests.Session, retries: int = 3) -> Optional[BeautifulSoup]:
    for attempt in range(retries):
        try:
            resp = session.get(url, timeout=15)
            resp.raise_for_status()
            return BeautifulSoup(resp.content, "html.parser")  # bytes: let bs4 detect utf-8 (resp.text guessed latin-1 -> mojibake)
        except requests.RequestException as e:
            log.warning(f"Attempt {attempt+1}/{retries} failed for {url}: {e}")
            if attempt < retries - 1:
                time.sleep(2 ** attempt)
    log.error(f"Giving up on {url}")
    return None


def _text(el) -> str:
    return el.get_text(separator=" ", strip=True) if el else ""


def _parse_control_id(raw: str) -> str:
    """Normalise 'ac-1' or 'AC-1:' → 'AC-1'."""
    return raw.strip().upper().replace("_", "-").rstrip(":")


def _extract_parameters(soup_section) -> list:
    """Extract parameter metadata from a parameters table or list."""
    params = []
    if not soup_section:
        return params
    rows = soup_section.find_all("tr")
    for row in rows:
        cells = row.find_all(["td", "th"])
        if len(cells) >= 2:
            param_id = _text(cells[0])
            if not param_id or param_id.lower() in ("id", "parameter"):
                continue
            param_type = _text(cells[1]) if len(cells) > 1 else ""
            param_desc = _text(cells[2]) if len(cells) > 2 else ""
            params.append({"id": param_id, "type": param_type, "description": param_desc})
    return params


def _extract_references(soup_section) -> list:
    """Extract external references as text list."""
    if not soup_section:
        return []
    return [a.get_text(strip=True) for a in soup_section.find_all("a") if a.get_text(strip=True)]


CONTROL_HEAD = re.compile(r'^([A-Za-z]{2}-\d+)\s*[:\-—]?\s*(.*)$')
SECTION_KEYS = (("risk", "risk_statement"), ("recommendation", "recommendation"),
                ("statement", "statement"), ("parameter", "parameters"), ("reference", "references"))


def _section_key(label: str) -> Optional[str]:
    low = label.lower()
    for needle, key in SECTION_KEYS:
        if needle in low:
            return key
    return None


def _parse_controls(soup, catalog: str, code: str) -> list:
    """Parse controls from a page. A control starts at an h2/h3 'XX-N: Title'; its
    section labels (Control Statement / Recommendations / Risk Statement / Parameters)
    are h2/h3 siblings too (h3 before the 2026-11 redesign, h2 now), so a control ends
    only at the next heading that itself looks like a control id.
    Also returns the profile level when the block carries 'Profile Level: N'."""
    category_name = CATEGORY_NAMES.get(code.lower(), code.upper())
    controls = []
    for h in soup.find_all(["h2", "h3"]):
        m = CONTROL_HEAD.match(h.get_text(" ", strip=True))
        if not m or not m.group(1).upper().startswith(code.upper() + "-") and code != "*":
            continue
        content, params, key = {}, [], None
        level = None
        for sib in h.find_next_siblings():
            if sib.name in ("h2", "h3") and CONTROL_HEAD.match(sib.get_text(" ", strip=True)):
                break
            text = sib.get_text(" ", strip=True)
            lm = re.search(r'Profile Level:\s*(\d+)', text, re.IGNORECASE)
            if lm and level is None:
                level = int(lm.group(1))
            if sib.name in ("h2", "h3", "h4"):
                key = _section_key(text)
            elif sib.name == "table":
                if key == "parameters":
                    params.extend(_extract_parameters(sib))
            elif key and key != "parameters":
                content[key] = (content.get(key, "") + " " + text).strip()
        controls.append({
            "id": m.group(1).upper(), "catalog": catalog, "category": code.lower(),
            "category_name": category_name, "title": m.group(2).strip(),
            "statement": content.get("statement", ""),
            "recommendation": content.get("recommendation", ""),
            "risk_statement": content.get("risk_statement", ""),
            "parameters": params, "references": [],
            "_level": level,
        })
    return controls


def _scrape_category(catalog: str, code: str, session: requests.Session) -> list:
    """Scrape all controls from one category page."""
    soup = _get(urljoin(BASE, f"/control-catalog/{catalog}/{code}/"), session)
    if not soup:
        return []
    controls = _parse_controls(soup, catalog, code)
    for c in controls:
        c.pop("_level", None)
    log.info(f"  {catalog}/{code}: {len(controls)} controls")
    return controls


def _scrape_ssp_profiles(session: requests.Session) -> dict:
    """Returns {profile_name: {control_id: level}}. Each profile page lists its controls
    as 'XX-N: Title' headings with a 'Profile Level: N' bullet (L0 mandatory, L1 hygiene)."""
    profiles = {}
    for profile_name, path in SSP_PROFILES.items():
        soup = _get(urljoin(BASE, path), session)
        found = {}
        if soup:
            for c in _parse_controls(soup, "ssp", "*"):
                if c["_level"] is not None:
                    found[c["id"]] = c["_level"]
        profiles[profile_name] = found
        log.info(f"  {profile_name}: {len(found)} controls mapped")
    return profiles


def _build_profile_index(profiles: dict) -> dict:
    """
    Invert profiles dict to: {control_id: {profile_name: level}} for easy lookup.
    """
    index = {}
    for profile_name, controls in profiles.items():
        for control_id, level in controls.items():
            index.setdefault(control_id, {})[profile_name] = level
    return index


def site_last_updated(session: requests.Session) -> str:
    """The catalog's own 'last updated on D Month YYYY' date (latest one on the index page), ISO format."""
    from datetime import datetime
    soup = _get(urljoin(BASE, "/control-catalog/cybersecurity/"), session)
    found = []
    if soup:
        for m in re.finditer(r'last updated on\s+(\d{1,2}\s+[A-Za-z]+\s+\d{4})', soup.get_text(" ", strip=True), re.I):
            try:
                found.append(datetime.strptime(m.group(1), "%d %B %Y").date().isoformat())
            except ValueError:
                pass
    return max(found) if found else ""


def make_session() -> requests.Session:
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    return session


def _degradation(out_dir: Path, controls: list, raw_profiles: dict) -> list:
    """Compare a fresh scrape with the files already on disk; return reasons it looks broken."""
    problems = []
    if controls:
        filled = sum(1 for c in controls if c["statement"] and c["recommendation"]) / len(controls)
        if filled < 0.8:
            problems.append(f"only {filled:.0%} of controls have statement+recommendation text (parser likely stale)")
    else:
        problems.append("no controls parsed")
    empty = [n for n, v in raw_profiles.items() if not v]
    if empty:
        problems.append(f"profiles with 0 controls: {', '.join(empty)}")
    old = out_dir / "cybersecurity_catalog.json"
    if old.exists():
        n_old = len(json.loads(old.read_text()))
        n_new = sum(1 for c in controls if c["catalog"] == "cybersecurity")
        if n_new < 0.8 * n_old:
            problems.append(f"cybersecurity controls fell from {n_old} to {n_new}")
    return problems


def main():
    parser = argparse.ArgumentParser(description="Scrape Singapore SSP control catalogs")
    parser.add_argument("--output-dir", default="chatbot/data/ssp",
                        help="Directory to write JSON files (default: chatbot/data/ssp)")
    parser.add_argument("--delay", type=float, default=0.5,
                        help="Seconds between requests (default: 0.5)")
    parser.add_argument("--force", action="store_true",
                        help="Write even if the scrape looks degraded vs the existing files")
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT

    # --- Scrape cybersecurity catalog ---
    log.info("Scraping cybersecurity catalog...")
    cyber_controls = []
    for code in CYBER_CATEGORIES:
        cyber_controls.extend(_scrape_category("cybersecurity", code, session))
        time.sleep(args.delay)

    # --- Scrape DSS catalog ---
    log.info("Scraping DSS catalog...")
    dss_controls = []
    for code in DSS_CATEGORIES:
        dss_controls.extend(_scrape_category("dss", code, session))
        time.sleep(args.delay)

    # --- Scrape SSP profiles ---
    log.info("Scraping SSP profiles...")
    raw_profiles = _scrape_ssp_profiles(session)
    profile_index = _build_profile_index(raw_profiles)

    # --- Guard: a layout change must not silently replace good data with empty fields ---
    problems = _degradation(out_dir, cyber_controls + dss_controls, raw_profiles)
    if problems and not args.force:
        for pr in problems:
            log.error(pr)
        log.error("Refusing to overwrite %s (use --force to override). Nothing written.", out_dir)
        sys.exit(2)

    # --- Write outputs ---
    cyber_path = out_dir / "cybersecurity_catalog.json"
    dss_path   = out_dir / "dss_catalog.json"
    ssp_path   = out_dir / "ssp_profiles.json"

    cyber_path.write_text(json.dumps(cyber_controls, indent=2, ensure_ascii=False))
    dss_path.write_text(json.dumps(dss_controls, indent=2, ensure_ascii=False))
    ssp_path.write_text(json.dumps(profile_index, indent=2, ensure_ascii=False))

    (out_dir / "ssp_meta.json").write_text(json.dumps({
        "source": BASE, "site_last_updated": site_last_updated(session), "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cybersecurity_controls": len(cyber_controls), "dss_controls": len(dss_controls),
        "profiles": {k: len(v) for k, v in raw_profiles.items()},
    }, indent=2))
    log.info(f"Wrote {len(cyber_controls)} cybersecurity controls → {cyber_path}")
    log.info(f"Wrote {len(dss_controls)} DSS controls → {dss_path}")
    log.info(f"Wrote profile index for {len(profile_index)} controls → {ssp_path}")

    if len(cyber_controls) < 50:
        log.warning("Cybersecurity control count is low — page structure may have changed, review output")


if __name__ == "__main__":
    main()
