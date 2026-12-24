"""The one-shot lab-scenario runner script (scripts/run_lab_scenarios.py) must detect all three."""
import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _runner():
    spec = importlib.util.spec_from_file_location("lab_runner", ROOT / "scripts/run_lab_scenarios.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_runner_exit_zero_all_detected():
    assert _runner().main(["--run-id", "EXR-TEST", "--json"]) == 0
