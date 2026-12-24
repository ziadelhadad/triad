"""Live Chain C1 (LLM/ML -> API) against the NileCart ASGI app via httpx/Starlette TestClient.
Deterministic: the chatbot leak is rule-based, so no API key or model is needed."""
import importlib.util
import pathlib

from starlette.testclient import TestClient

from red.app.triad_red.llm_chain import run_llm_chain

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _app():
    spec = importlib.util.spec_from_file_location(
        "nilecart_main_c1", ROOT / "targets/nilecart/app/main.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _client(mod):
    return TestClient(mod.app, base_url="http://nilecart")


def test_c1_chain_verified_end_to_end():
    mod = _app()
    with _client(mod) as c:
        f = run_llm_chain("http://nilecart", "EXR-20261224-C1", client=c, canary=mod.CHATBOT_CANARY)
    assert f.verified is True
    assert [s.action for s in f.steps] == [
        "indirect_prompt_injection", "system_prompt_extraction",
        "exposed_internal_endpoint", "bola_cross_tenant_order"]
    assert f.domain == "llm_ml"


def test_benign_chat_does_not_leak():
    mod = _app()
    with _client(mod) as c:
        r = c.post("/api/chat", json={"message": "where is my order?"})
    assert mod.CHATBOT_CANARY not in r.json()["reply"]
