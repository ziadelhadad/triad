"""The defense-panel checks must run on any laptop without Docker and show the safe behaviour."""
import importlib.util
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("panel_checks", ROOT / "scripts/panel_checks.py")
panel = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(panel)


@pytest.mark.parametrize("name, expected", [
    ("allowlist", "requests sent: 0"),
    ("model-down", "priority=P1"),
    ("variants", "auto_contained=False"),
    ("approval", "pending_approval"),
    ("event-order", "10:00 -> 10:05"),
    ("bia", "VIOLATION: RTO+WRT = 75 min EXCEEDS MTD 60 min"),
    ("optimizer", "same=True"),
    ("sign-off", "HTTP 403"),
    ("document", "CONFLICT GDPR:Art.17"),
])
def test_check_shows_expected_result(name, expected, capsys):
    assert panel.main([name]) == 0
    assert expected in capsys.readouterr().out


def test_detection_does_not_depend_on_the_run_id(capsys):
    panel.main(["no-run-id"])
    out = capsys.readouterr().out
    assert out.count("RULE-WEBATTACK-01 [critical] confidence=0.97") == 3
    assert "run ID among the ML features: False" in out


def test_bad_payloads_never_move_the_risk(capsys):
    panel.main(["payloads"])
    out = capsys.readouterr().out
    assert out.count("HTTP 422") == 4 and out.count("risk=20.0") == 6
