import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "sarif_gate.py"


def _write_sarif(path: Path, results=None, diff_props="present"):
    run = {
        "tool": {
            "driver": {
                "name": "SAINT-Toolkit Sovereign",
                "rules": [
                    {"id": "SAINT-CRIT", "properties": {"severity": "Critical"}},
                    {"id": "SAINT-HIGH", "properties": {"severity": "High"}},
                    {"id": "SAINT-LOW", "properties": {"severity": "Low"}},
                ],
            }
        },
        "results": results or [],
    }
    if diff_props == "present":
        run["properties"] = {"saintDifferential": {"new_count": 0, "regressed_count": 0}}
    elif isinstance(diff_props, dict):
        run["properties"] = {"saintDifferential": diff_props}
    path.write_text(json.dumps({"version": "2.1.0", "runs": [run]}), encoding="utf-8")


def _run_gate(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
    )


def test_sarif_gate_passes_clean_differential(tmp_path: Path):
    sarif = tmp_path / "saint.sarif.json"
    diff = tmp_path / "diff_summary.json"
    _write_sarif(sarif, results=[
        {"ruleId": "SAINT-LOW", "level": "note", "properties": {"diff_state": "new"}}
    ])
    diff.write_text(json.dumps({"regressed_count": 0}), encoding="utf-8")

    res = _run_gate("--sarif", str(sarif), "--diff", str(diff), "--require-differential")
    assert res.returncode == 0
    assert "PASS: SARIF regression gate satisfied." in res.stdout


def test_sarif_gate_fails_when_differential_missing(tmp_path: Path):
    sarif = tmp_path / "saint.sarif.json"
    _write_sarif(sarif, diff_props=None)

    res = _run_gate("--sarif", str(sarif), "--require-differential")
    assert res.returncode == 2
    assert "Missing saintDifferential" in res.stderr


def test_sarif_gate_fails_on_new_high_or_regression(tmp_path: Path):
    sarif = tmp_path / "saint.sarif.json"
    _write_sarif(sarif, results=[
        {"ruleId": "SAINT-HIGH", "level": "warning", "properties": {"diff_state": "new"}},
        {"ruleId": "SAINT-CRIT", "level": "error", "properties": {"diff_state": "regressed"}},
    ])

    res = _run_gate("--sarif", str(sarif), "--max-new-critical", "0", "--max-new-high", "0", "--max-regressed", "0")
    assert res.returncode == 1
    assert "new_critical=1" in res.stdout
    assert "new_high=1" in res.stdout
    assert "regressed=1" in res.stdout


def test_sarif_gate_respects_diff_summary_regressed_override(tmp_path: Path):
    sarif = tmp_path / "saint.sarif.json"
    diff = tmp_path / "diff_summary.json"
    _write_sarif(sarif, results=[])
    diff.write_text(json.dumps({"regressed_count": 2}), encoding="utf-8")

    res = _run_gate("--sarif", str(sarif), "--diff", str(diff), "--max-regressed", "0")
    assert res.returncode == 1
    assert "regressed=2 (max 0)" in res.stdout
