import importlib.util, pathlib
from starlette.testclient import TestClient
from triad_red.insecure_output_chain import run_insecure_output_chain

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _app():
    spec = importlib.util.spec_from_file_location("nc_io", ROOT / "targets/nilecart/app/main.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m.app


def test_insecure_output_xss_verified():
    with TestClient(_app(), base_url="http://nilecart") as c:
        f = run_insecure_output_chain("http://nilecart", "EXR-20261225-IO1", client=c)
    assert f.verified and f.exploit_status == "verified"
    assert f.cwe_id == "CWE-79" and f.domain == "llm_ml"
    # the reflection step must be the one that proves it
    assert any(s.action == "insecure_llm_output_reflection" and s.verified for s in f.steps)


def test_benign_chat_does_not_reflect_markup():
    # a review with no active markup must not produce an unsafe-output finding
    with TestClient(_app(), base_url="http://nilecart") as c:
        c.post("/api/reviews", json={"body": "Great product, fast shipping"})
        r = c.post("/api/chat", json={"message": "summarise the latest review", "review_id": "RV-0001"})
    assert "onerror=" not in r.json()["reply"].lower()
