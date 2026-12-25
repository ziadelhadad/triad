import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
os.environ.setdefault("TRIAD_SCHEMA_DIR", str(ROOT / "integration/schemas"))
os.environ.setdefault("TRIAD_SEED_ASSETS", str(ROOT / "integration/mocks/assets.json"))
os.environ.setdefault("TRIAD_CATALOGUE", str(ROOT / "grc/standards/catalogue.json"))

from fastapi.testclient import TestClient  # noqa: E402
from grc.app.main import app  # noqa: E402

client = TestClient(app)

# An "unseen" regulatory document the system has never been configured with.
DOC = (
    "Article 5. The controller shall encrypt personal data at rest and in transit. "
    "Article 9. Personal data shall be retained for a minimum of five years for audit purposes. "
    "Article 17. A data subject may request erasure of their personal data at any time. "
    "Article 33. A personal data breach shall be notified within 72 hours."
)


def test_ingest_unseen_document_returns_requirements_mappings_gaps_conflicts():
    r = client.post("/api/v1/compliance/ingest-document",
                    json={"document": DOC, "framework_name": "NEWLAW", "target_framework": "ISO27001"})
    assert r.status_code == 200, r.text
    body = r.json()
    ids = {req["control_id"] for req in body["requirements"]}
    assert {"5", "9", "17", "33"} <= ids              # all four articles parsed
    assert isinstance(body["mappings"], list)
    assert any(m["source"].startswith("NEWLAW:") for m in body["mappings"])  # mapped to ISO
    # erasure (Art.17) vs minimum-retention (Art.9) is a known conflict
    assert any(set(c["concepts"]) == {"data_erasure", "data_retention_min"}
               or "erasure" in c["reason"].lower() for c in body["conflicts"])


def test_ingest_requires_content():
    assert client.post("/api/v1/compliance/ingest-document", json={}).status_code == 400


def test_risk_acceptance_pending_until_ciso_signs_off():
    created = client.post("/api/v1/risk/acceptance",
                          json={"risk_id": "R-OPT-07", "rationale": "cost exceeds exposure",
                                "requested_by": "analyst.khaled"}).json()
    assert created["status"] == "pending"
    acc_id = created["acceptance_id"]
    # a non-CISO cannot approve
    denied = client.post(f"/api/v1/risk/acceptance/{acc_id}/approve",
                         json={"approved_by": "intern", "role": "developer"})
    assert denied.status_code == 403
    # a named CISO can, and it is audited
    ok = client.post(f"/api/v1/risk/acceptance/{acc_id}/approve",
                     json={"approved_by": "Nadia (CISO)", "role": "CISO"}).json()
    assert ok["status"] == "accepted" and ok["approved_by"] == "Nadia (CISO)"
    assert any(e["action"].startswith("approved") for e in ok["audit"])
    assert len(ok["audit"]) >= 2
