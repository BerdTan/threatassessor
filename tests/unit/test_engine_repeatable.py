"""The same diagram must give the same attack paths and controls in every process."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUN = """
import json, logging, sys
logging.disable(logging.CRITICAL)
from chatbot.modules.agents.analysts.threat_analyst import ThreatAnalyst
d = ThreatAnalyst().execute({"architecture_path": sys.argv[1]}).data
print(json.dumps([d.get("expected_attack_paths"), d.get("control_recommendations")], sort_keys=True))
"""


@pytest.mark.parametrize("name", ["23_bookservices", "27_govtech_agentic_cloud", "id001_sso_federation"])
def test_two_processes_agree(name):
    def run(seed):
        # Jev is an outside scorer whose answers move; it is opt-in and not part of this promise
        # The engine wants a provider key to start; a placeholder also keeps this test from spending
        env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": str(ROOT), "JEV_ENABLED": "0",
               "OPENROUTER_API_KEY": "placeholder"}
        diagram = str(ROOT / "tests/data/architectures" / f"{name}.mmd")
        return subprocess.run([sys.executable, "-c", RUN, diagram], cwd=ROOT, env=env,
                              capture_output=True, text=True, check=True).stdout

    first, second = run("1"), run("3")
    assert first == second, "output differs between processes"
