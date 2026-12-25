"""
Database control coverage in the generated after.mmd.

Builds the diagram from the committed fixture, so it needs no saved report, no model and no network.
"""

import re
from pathlib import Path

from chatbot.modules.ground_truth_generator import generate_ground_truth
from chatbot.modules.threat_report import generate_before_after_diagrams

MMD = Path(__file__).parent / "data" / "architectures" / "00_serviceentry.mmd"

DATABASES = ["UserDB", "AccessLogDB", "Cache"]
EXPECTED = {
    "NEW_BACKUP": ["UserDB", "AccessLogDB"],  # not Cache: its contents are volatile
    "NEW_LOGGING": DATABASES,
    "NEW_DLP": DATABASES,
}


def test_serviceentry_database_coverage():
    gt = generate_ground_truth(str(MMD), use_llm=False, enable_ssp=False, architecture_name="00_serviceentry")
    _, after = generate_before_after_diagrams(str(MMD), gt)
    missing = [
        f"{control} not connected to {db}"
        for control, databases in EXPECTED.items()
        for db in databases
        if not re.search(rf"^\s*{db}\b.*\b{control}\b", after, re.MULTILINE)
    ]
    assert not missing, missing
