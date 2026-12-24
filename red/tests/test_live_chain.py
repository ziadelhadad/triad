"""The live NileCart chain runs the real HTTP agent code against the real target ASGI app
(wired through httpx.ASGITransport — no network socket), proving each step with its oracle."""
import importlib.util
import pathlib

from starlette.testclient import TestClient

from red.app.triad_red.live_chain import run_live_chain

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _nilecart_app():
    spec = importlib.util.spec_from_file_location(
        "nilecart_main", ROOT / "targets/nilecart/app/main.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.app


def _client():
    # TestClient is an httpx.Client with base_url set, driving the ASGI app in-process.
    return TestClient(_nilecart_app(), base_url="http://nilecart")


def test_live_chain_verified_end_to_end():
    with _client() as c:
        f = run_live_chain("http://nilecart", "EXR-20261224-TEST", client=c)
    assert f.verified is True
    assert f.exploit_status == "verified"
    assert [s.action for s in f.steps] == [
        "reflected_xss", "sqli_auth_bypass", "bola_read_order", "negative_qty_checkout"]
    assert all(s.verified for s in f.steps)


def test_live_chain_payload_is_schema_shaped():
    with _client() as c:
        f = run_live_chain("http://nilecart", "EXR-20261224-TEST", client=c)
    p = f.to_payload()
    assert p["exercise_run_id"] == "EXR-20261224-TEST"
    assert p["assurance"] == "verified"
    assert p["mitre_technique_id"] == "T1190"
    assert len(p["chain"]) == 4
    assert p["verified_poc"]["oracle"] == "wallet_increased_after_negative_qty"
