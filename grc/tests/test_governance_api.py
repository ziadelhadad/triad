import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
os.environ.setdefault("TRIAD_SCHEMA_DIR", str(ROOT / "integration/schemas"))
os.environ.setdefault("TRIAD_SEED_ASSETS", str(ROOT / "integration/mocks/assets.json"))
os.environ.setdefault("TRIAD_CATALOGUE", str(ROOT / "grc/standards/catalogue.json"))

from fastapi.testclient import TestClient  # noqa: E402

from grc.app.main import app  # noqa: E402

client = TestClient(app)


def test_policy_hierarchy_endpoint():
    r = client.get("/api/v1/governance/policy-hierarchy", params={"control_id": "A.9.4"})
    assert r.status_code == 200
    tiers = r.json()
    assert [t["level"] for t in tiers] == ["executive_mandate", "policy", "standard", "procedure"]


def test_ai_models_endpoint():
    r = client.get("/api/v1/governance/ai-models")
    assert r.status_code == 200
    assert {e["system"] for e in r.json()} >= {"red", "blue", "grc"}


def test_sla_audit_endpoint():
    r = client.post("/api/v1/governance/sla-audit",
                    json={"clause": "vendor will use best efforts to respond timely"})
    assert r.status_code == 200
    assert r.json()["enforceable"] is False


def test_findings_list_endpoint():
    r = client.get("/api/v1/findings")
    assert r.status_code == 200 and isinstance(r.json(), list)
