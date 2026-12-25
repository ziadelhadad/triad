import os, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[2]
os.environ.setdefault("TRIAD_SCHEMA_DIR", str(ROOT / "integration/schemas"))
os.environ.setdefault("TRIAD_SEED_ASSETS", str(ROOT / "integration/mocks/assets.json"))
os.environ.setdefault("TRIAD_CATALOGUE", str(ROOT / "grc/standards/catalogue.json"))
from fastapi.testclient import TestClient  # noqa: E402
from grc.app.main import app  # noqa: E402
client = TestClient(app)


def test_full_matrix_ordered_and_complete():
    rows = client.get("/api/v1/csirt/escalation").json()
    assert [r["severity"] for r in rows] == ["critical", "high", "medium", "low"]
    for r in rows:
        assert r["notify_roles"] and r["notify_within"] and r["action"] and r["escalate_to"]


def test_critical_pages_ciso_with_breach_deadlines():
    row = client.get("/api/v1/csirt/escalation", params={"severity": "critical"}).json()
    assert "CISO" in row["notify_roles"] and row["priority"] == "P1"
    assert "GDPR" in row["regulatory_breach_deadlines"]
