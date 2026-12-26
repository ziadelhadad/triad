import copy
import json
import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
os.environ.setdefault("TRIAD_SCHEMA_DIR", str(ROOT / "integration/schemas"))
os.environ.setdefault("TRIAD_SEED_ASSETS", str(ROOT / "integration/mocks/assets.json"))
os.environ.setdefault("TRIAD_CATALOGUE", str(ROOT / "grc/standards/catalogue.json"))

from fastapi.testclient import TestClient  # noqa: E402

from grc.app.main import app  # noqa: E402

client = TestClient(app)
FINDING = json.loads((ROOT / "integration/mocks/finding_chain.json").read_text())
INCIDENT = json.loads((ROOT / "integration/mocks/incident.json").read_text())


def test_risk_register_rises_with_verified_finding():
    base = {r["asset_id"]: r for r in client.get("/api/v1/risk/register").json()}
    client.post("/api/v1/findings", json=copy.deepcopy(FINDING))
    after = {r["asset_id"]: r for r in client.get("/api/v1/risk/register").json()}
    assert after["AST-WEB-SHOP"]["residual"] >= base["AST-WEB-SHOP"]["residual"]
    assert after["AST-WEB-SHOP"]["findings"] >= 1


def test_mappings_and_conflicts_endpoints():
    m = client.get("/api/v1/mappings", params={"source": "GDPR", "target": "ISO27001"}).json()
    assert isinstance(m, list) and m
    conflicts = client.get("/api/v1/conflicts").json()
    assert any(c["source"].startswith("GDPR") or c["target"].startswith("GDPR") for c in conflicts)


def test_spofs_endpoint_flags_db():
    s = client.get("/api/v1/spofs").json()
    assert any(x["asset_id"] == "AST-DB-MAIN" and x["is_spof"] for x in s)


def test_dashboard_served():
    r = client.get("/dashboard")
    assert r.status_code == 200 and "Cyber Pulse" in r.text and "risk register" in r.text.lower()


def test_dashboard_assets_served():
    html = client.get("/dashboard").text
    for name in ("console.css", "console.js", "archivo.woff2"):
        assert f"/dashboard/static/{name}" in html
        assert client.get(f"/dashboard/static/{name}").status_code == 200


def test_risk_history_follows_the_score():
    client.post("/api/v1/findings", json=copy.deepcopy(FINDING))
    client.post("/api/v1/incidents", json=copy.deepcopy(INCIDENT))
    shop = next(r for r in client.get("/api/v1/risk/register").json() if r["asset_id"] == "AST-WEB-SHOP")
    assert [h["by"] for h in shop["history"]][:2] == ["grc", "red"]
    assert shop["history"][-1]["by"] == "blue"
    assert shop["history"][-1]["score"] == shop["residual"]
