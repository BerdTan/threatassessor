"""How much of an expert review actually happened.

A critic that failed leaves a gap in the assessment. Reports say so instead of showing its
placeholder score of 0 or calling the result validated (Entry 345).
"""

import os
from pathlib import Path
from typing import Dict

_ROUTING = Path(__file__).resolve().parents[2] / "policies" / "model_routing.yaml"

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
    recovered = {name: f"{result['recovered_by']} after: {result.get('first_failure') or 'failure'}"
                 for name, result in validations.items()
                 if isinstance(result, dict) and result.get("recovered_by")}
    return {"reviewed": len(validations) - len(failed), "total": len(validations), "failed": failed,
            "recovered": recovered, "core_missing": any(name in failed for name in CORE_CRITICS)}


def coverage_line(coverage: Dict) -> str:
    """One sentence naming what was not assessed; "" when every critic gave an answer."""
    if not coverage.get("failed"):
        return ""
    missed = "; ".join(f"{LABELS.get(name, name)} ({reason})" for name, reason in coverage["failed"].items())
    return f"{coverage['reviewed']} of {coverage['total']} critics reviewed. Not assessed: {missed}."


def mark_substitution(score, response) -> None:
    """Record on a critic's score that a different model answered than the one asked for."""
    asked = getattr(response, "requested_model", "")
    if isinstance(asked, str) and asked:
        score.recovered_by = response.model
        score.first_failure = f"asked for {asked}: {response.fallback_reason or 'call failed'}"


def recovery_line(coverage: Dict) -> str:
    """Which critics answered only on the backup model; "" when none did."""
    if not coverage.get("recovered"):
        return ""
    names = "; ".join(f"{LABELS.get(name, name)} ({how})" for name, how in coverage["recovered"].items())
    return f"Answered on a backup model: {names}."


def recovery_models() -> list:
    """Models a failed critic may be retried on, in order; [] when recovery is off."""
    env = os.environ.get("TA_CRITIC_RECOVERY_MODELS")
    if env is not None:
        return [] if env.strip().lower() in ("", "off") else [m.strip() for m in env.split(",") if m.strip()]
    try:
        import yaml
        config = yaml.safe_load(_ROUTING.read_text()) or {}
        return list((config.get("critic_recovery") or {}).get("models") or [])
    except Exception:
        return []


def has_key(model: str) -> bool:
    """Whether the model's provider can be called: a backup with no key is not an attempt."""
    from agentic.providers import get_manifest, infer_provider_from_model
    provider = infer_provider_from_model(model)
    manifest = (get_manifest(provider) if provider else None) or {}
    env = manifest.get("api_key_env")
    return not env or bool(manifest.get("region_env")) or bool(os.environ.get(env))


def failure_reason(exc: Exception) -> str:
    """Why a model call failed, as error class names only: messages can carry request details."""
    import re
    names = [n for n in re.findall(r"\b\w+(?:Error|Exception|Timeout)\b", str(exc)) if n != "RuntimeError"]
    return "model call failed: " + (names[-1] if names else type(exc).__name__)
