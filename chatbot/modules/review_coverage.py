"""How much of an expert review actually happened.

A critic that failed leaves a gap in the assessment. Reports say so instead of showing its
placeholder score of 0 or calling the result validated (Entry 345).
"""

from typing import Dict

# Without these three the assessment has not been reviewed; Purple Team and Blackhat add to it
CORE_CRITICS = ("architect", "tester", "red_team")

LABELS = {"architect": "Architect", "tester": "Tester", "red_team": "Red Team",
          "purple_team": "Purple Team", "blackhat": "Blackhat"}


def review_coverage(expert_validations: Dict) -> Dict:
    """{"reviewed": n, "total": m, "failed": {critic: reason}, "core_missing": bool}"""
    validations = expert_validations or {}
    failed = {name: (result.get("failure") or "reason not recorded")
              for name, result in validations.items()
              if isinstance(result, dict) and result.get("validation_status") == "ERROR"}
    return {"reviewed": len(validations) - len(failed), "total": len(validations), "failed": failed,
            "core_missing": any(name in failed for name in CORE_CRITICS)}


def coverage_line(coverage: Dict) -> str:
    """One sentence naming what was not assessed; "" when every critic gave an answer."""
    if not coverage.get("failed"):
        return ""
    missed = "; ".join(f"{LABELS.get(name, name)} ({reason})" for name, reason in coverage["failed"].items())
    return f"{coverage['reviewed']} of {coverage['total']} critics reviewed. Not assessed: {missed}."


def failure_reason(exc: Exception) -> str:
    """Why a model call failed, as error class names only: messages can carry request details."""
    import re
    names = [n for n in re.findall(r"\b\w+(?:Error|Exception|Timeout)\b", str(exc)) if n != "RuntimeError"]
    return "model call failed: " + (names[-1] if names else type(exc).__name__)
