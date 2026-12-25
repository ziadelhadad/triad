import importlib.util, pathlib
from starlette.testclient import TestClient
from triad_red.workflow_chain import run_workflow_chain
from triad_blue.detect import Detector
from triad_blue.parsers import parse_web_access

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _app():
    spec = importlib.util.spec_from_file_location("nc_wf", ROOT / "targets/nilecart/app/main.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m.app


def test_workflow_bypass_verified_and_schema_valid():
    with TestClient(_app(), base_url="http://nilecart") as c:
        f = run_workflow_chain("http://nilecart", "EXR-20261225-0002", client=c)
    assert f.verified and f.exploit_status == "verified"
    ev = f.to_event()
    assert ev["payload"]["domain"] == "business_logic"
    assert ev["payload"]["cwe_id"] == "CWE-841"


def test_blue_maps_workflow_bypass():
    e = parse_web_access({"host": "nilecart", "src_ip": "10.0.0.9", "method": "POST",
                          "path": "/api/checkout/place", "note": "workflow_bypass_unpaid",
                          "status": 200})
    assert e.action == "workflow_bypass"
