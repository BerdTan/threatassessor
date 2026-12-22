from pathlib import Path

import scripts.leakguard.surfaces as sf


def _world(tmp_path, listed):
    (tmp_path / "routes").mkdir()
    for n in ("a.py", "b.py"):
        (tmp_path / "routes" / n).write_text("x=1\n")
    pol = tmp_path / "p.yaml"
    import yaml
    pol.write_text(yaml.safe_dump({"discover": ["routes/*.py"], "ignore": [], "surfaces": listed}))
    return pol


def test_new_unlisted_surface_fails(tmp_path):
    pol = _world(tmp_path, {"routes/a.py": {"status": "probed"}})
    errors, _ = sf.check(tmp_path, pol)
    assert errors == ["unlisted surface: routes/b.py"]


def test_all_listed_passes_and_counts(tmp_path):
    pol = _world(tmp_path, {"routes/a.py": {"status": "probed"}, "routes/b.py": {"status": "open"}})
    errors, counts = sf.check(tmp_path, pol)
    assert errors == [] and counts["open"] == 1 and counts["probed"] == 1


def test_exempt_needs_a_reason_and_status_must_be_known(tmp_path):
    pol = _world(tmp_path, {"routes/a.py": {"status": "exempt"}, "routes/b.py": {"status": "fine"}})
    errors, _ = sf.check(tmp_path, pol)
    assert any("exempt without a reason" in e for e in errors) and any("bad status" in e for e in errors)


def test_real_registry_has_no_errors():
    errors, _ = sf.check(sf.ROOT, sf.ROOT / "policies/leak_surfaces.yaml")
    assert errors == []
