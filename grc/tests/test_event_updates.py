"""Updates to the same incident: late, repeated and conflicting messages, and a completed recovery."""
import copy
import importlib.util
import json
import os
import pathlib
import uuid

import pytest
from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parents[2]
os.environ.setdefault("TRIAD_SCHEMA_DIR", str(ROOT / "integration/schemas"))
os.environ.setdefault("TRIAD_SEED_ASSETS", str(ROOT / "integration/mocks/assets.json"))
os.environ.setdefault("TRIAD_CATALOGUE", str(ROOT / "grc/standards/catalogue.json"))
INCIDENT = json.loads((ROOT / "integration/mocks/incident.json").read_text(encoding="utf-8"))


@pytest.fixture
def client():
    """A fresh service per test, because GRC keeps its events in memory."""
    spec = importlib.util.spec_from_file_location("grc_fresh", ROOT / "grc/app/main.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return TestClient(module.app)


def _send(client, at: str | None, **payload):
    event = copy.deepcopy(INCIDENT)
    event["event_id"] = str(uuid.uuid4())
    event["payload"].update(payload)
    event["produced_at"] = at
    if at is None:
        del event["produced_at"]
    return client.post("/api/v1/incidents", json=event)


def _shop(client) -> dict:
    return next(r for r in client.get("/api/v1/risk/register").json() if r["asset_id"] == "AST-WEB-SHOP")


def test_older_message_does_not_replace_newer_state(client):
    assert _send(client, "2026-12-18T14:00:00Z", residual_status="contained").json()["accepted"]
    risk = _shop(client)["residual"]
    late = _send(client, "2026-12-18T15:30:00+02:00", residual_status="open")   # 13:30 UTC
    assert late.status_code == 200 and late.json()["stale"] and not late.json()["accepted"]
    assert client.get("/api/v1/incidents").json()[0]["residual_status"] == "contained"
    assert _shop(client)["residual"] == risk


def test_newer_message_updates_the_incident_and_records_recovery(client):
    _send(client, "2026-12-18T14:00:00Z")
    assert client.get("/api/v1/incidents").json()[0]["mttr_sec"] is None
    done = _send(client, "2026-12-18T15:00:00Z", residual_status="remediated", mttr_sec=3600.0)
    assert done.json()["accepted"]
    incidents = client.get("/api/v1/incidents").json()
    assert len(incidents) == 1 and incidents[0]["mttr_sec"] == 3600.0


def test_missing_timestamp_is_rejected(client):
    assert _send(client, None).status_code == 422
    assert client.get("/api/v1/incidents").json() == []


def test_two_different_containments_do_not_show_a_wrong_band(client):
    """Regression: a remaining risk of 0 was labelled with the band of the starting risk."""
    _send(client, "2026-12-18T14:00:00Z")
    _send(client, "2026-12-18T14:00:00Z", incident_id="INC-7C8D9E0F1A2C", containment_action="isolate_host")
    row = _shop(client)
    assert row["residual"] == 0.0 and row["band"] == "Low"
