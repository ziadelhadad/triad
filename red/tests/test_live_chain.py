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
    assert "user 1042 read an order owned by 2001" in f.steps[2].evidence


def test_live_chain_payload_is_schema_shaped():
    with _client() as c:
        f = run_live_chain("http://nilecart", "EXR-20261224-TEST", client=c)
    p = f.to_payload()
    assert p["exercise_run_id"] == "EXR-20261224-TEST"
    assert p["assurance"] == "verified"
    assert p["mitre_technique_id"] == "T1190"
    assert len(p["chain"]) == 4
    assert p["target_asset"] == "AST-WEB-SHOP"
    assert p["verified_poc"]["oracle"] == "state_diff"
    assert p["verified_poc"]["request"]["url"] == "http://nilecart/api/checkout"


def test_wallet_oracle_rejects_a_patched_checkout_even_when_balance_is_high():
    """A balance left over from an earlier run is not proof: the credit itself must be observed."""
    spec = importlib.util.spec_from_file_location(
        "nilecart_patched", ROOT / "targets/nilecart/app/main.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class FrozenWallets(dict):
        def __setitem__(self, key, value):
            pass

    mod.WALLETS = FrozenWallets({"1042": 295.0, "2001": 295.0})
    with TestClient(mod.app, base_url="http://nilecart") as c:
        f = run_live_chain("http://nilecart", "EXR-20261224-TEST", client=c)
    assert f.steps[3].verified is False
    assert f.verified is False
