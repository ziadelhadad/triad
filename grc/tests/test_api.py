import copy
import json
import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
os.environ.setdefault("TRIAD_SCHEMA_DIR", str(ROOT / "integration/schemas"))
os.environ.setdefault("TRIAD_SEED_ASSETS", str(ROOT / "integration/mocks/assets.json"))

from fastapi.testclient import TestClient  # noqa: E402

from grc.app.main import app  # noqa: E402

client = TestClient(app)
FINDING = json.loads((ROOT / "integration/mocks/finding_chain.json").read_text())
INCIDENT = json.loads((ROOT / "integration/mocks/incident.json").read_text())


def test_asset_profiles():
    r = client.get("/api/v1/assets/profile")
    assert r.status_code == 200 and len(r.json()) >= 5
    assert client.get("/api/v1/assets/profile", params={"asset_id": "AST-NOPE"}).status_code == 404


def test_bad_timestamp_rejected():
    ev = copy.deepcopy(FINDING)
    ev["event_id"] = "3d5f0b1e-7c42-4e0a-8a55-9b1f6c2d4e70"
    ev["payload"]["observed_at"] = "yesterday"
    r = client.post("/api/v1/findings", json=ev)
    assert r.status_code == 422
    assert "date-time" in str(r.json()["detail"]["errors"])


def test_finding_is_idempotent():
    ev = copy.deepcopy(FINDING)
    first = client.post("/api/v1/findings", json=ev).json()
    second = client.post("/api/v1/findings", json=ev).json()
    assert first["accepted"] is True
    assert second["duplicate"] is True


def test_malformed_incident_rejected():
    ev = copy.deepcopy(INCIDENT)
    del ev["payload"]["explanation"]
    r = client.post("/api/v1/incidents", json=ev)
    assert r.status_code == 422 and r.json()["detail"]["rejected"]


def test_unknown_asset_rejected():
    ev = copy.deepcopy(INCIDENT)
    ev["event_id"] = "00000000-0000-4000-8000-000000000001"
    ev["payload"]["target_asset"] = "AST-UNKNOWN"
    assert client.post("/api/v1/incidents", json=ev).status_code == 422


def test_wrong_event_type_rejected():
    ev = copy.deepcopy(INCIDENT)
    ev["event_id"] = "00000000-0000-4000-8000-000000000002"
    assert client.post("/api/v1/findings", json=ev).status_code == 422
