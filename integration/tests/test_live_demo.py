"""The live demo loop against the real apps: the attack on NileCart must produce findings GRC accepts,
and the dashboard's risk register must move. Mocks alone missed a contract mismatch here."""
import importlib.util
import json
import os
import pathlib

import pytest
from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parents[2]
os.environ.setdefault("TRIAD_SCHEMA_DIR", str(ROOT / "integration/schemas"))
os.environ.setdefault("TRIAD_SEED_ASSETS", str(ROOT / "integration/mocks/assets.json"))
os.environ.setdefault("TRIAD_CATALOGUE", str(ROOT / "grc/standards/catalogue.json"))

from triad_blue.detect import Detector  # noqa: E402
from triad_blue.parsers import parse_web_access  # noqa: E402
from triad_blue.soar import default_soar  # noqa: E402
from triad_integration import live_demo  # noqa: E402
from triad_red.live_chain import run_live_chain  # noqa: E402
from triad_red.llm_chain import run_llm_chain  # noqa: E402

RUN_ID = "EXR-20261224-TEST"


def _load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def nilecart():
    with TestClient(_load("nilecart_live_demo", "targets/nilecart/app/main.py").app,
                    base_url="http://nilecart") as c:
        yield c


@pytest.fixture
def grc():
    # A fresh module per test, because GRC keeps its findings and incidents in memory.
    with TestClient(_load("grc_live_demo", "grc/app/main.py").app) as c:
        yield c


@pytest.mark.parametrize("chain,asset", [(run_live_chain, "AST-WEB-SHOP"),
                                         (run_llm_chain, "AST-CHATBOT")])
def test_grc_accepts_live_findings_and_raises_risk(chain, asset, nilecart, grc):
    before = live_demo.risk_row(grc, asset)["residual"]
    finding = chain("http://nilecart", RUN_ID, client=nilecart)
    assert finding.verified
    assert live_demo.publish(grc, "findings", finding.to_event())["accepted"]
    assert live_demo.risk_row(grc, asset)["residual"] > before


@pytest.mark.parametrize("approver", ["Test Approver", None])
def test_risk_drops_only_after_human_approval(approver, nilecart, grc, capsys):
    finding = run_live_chain("http://nilecart", RUN_ID, client=nilecart).to_event()
    logs = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.startswith("{")]
    live_demo.publish(grc, "findings", finding)
    raised = live_demo.risk_row(grc, "AST-WEB-SHOP")
    assert raised["band"] == "Critical"

    alert = Detector().detect([parse_web_access(r) for r in logs])[0]
    result = live_demo.contain(default_soar(), alert,
                               live_demo.asset_profile(grc, "AST-WEB-SHOP"), approver)
    incident = live_demo.build_incident_event(alert, finding["payload"], result,
                                              mttd_sec=1.0, mttc_sec=2.0)
    assert live_demo.publish(grc, "incidents", incident)["accepted"]

    after = live_demo.risk_row(grc, "AST-WEB-SHOP")["residual"]
    if approver:
        assert incident["payload"]["residual_status"] == "contained"
        assert after < raised["residual"]
    else:
        assert incident["payload"]["containment_action"] == "pending_approval"
        assert after == raised["residual"]


def test_rejected_event_is_reported(grc):
    with pytest.raises(live_demo.GRCRejected):
        live_demo.publish(grc, "findings", {"event_type": "red.finding"})


def test_demo_says_so_when_grc_did_not_store_an_event(capsys):
    live_demo.warn_if_not_stored({"accepted": True, "duplicate": False})
    assert capsys.readouterr().out == ""
    live_demo.warn_if_not_stored({"accepted": False, "duplicate": True})
    live_demo.warn_if_not_stored({"accepted": False, "duplicate": False, "stale": True})
    out = capsys.readouterr().out
    assert "duplicate" in out and "older than" in out
