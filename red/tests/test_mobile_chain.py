import importlib.util, pathlib
from starlette.testclient import TestClient
from triad_red.mobile_chain import run_mobile_api_chain

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _app():
    spec = importlib.util.spec_from_file_location("nc_mob", ROOT / "targets/nilecart/app/main.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m.app


def test_mobile_chain_verified_and_steps():
    with TestClient(_app(), base_url="http://nilecart") as c:
        f = run_mobile_api_chain("http://nilecart", "EXR-20261225-MB1", client=c)
    assert f.verified and f.domain == "mobile_api"
    actions = {s.action: s.verified for s in f.steps}
    assert actions["openapi_recon"] and actions["unsigned_token_accepted"] and actions["bola_read_other_user"]


def test_mobile_requires_a_token():
    with TestClient(_app(), base_url="http://nilecart") as c:
        assert c.get("/api/mobile/v1/users/1042").status_code == 401
        # a signed-looking but absent token is still rejected only when missing; unsigned is accepted
        openapi = c.get("/api/mobile/v1/openapi.json").json()
    assert openapi["openapi"].startswith("3.0")
