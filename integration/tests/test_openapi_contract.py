"""The submitted OpenAPI file must describe the API that really runs: same paths, same methods, and
real replies that fit the documented schemas."""
import copy
import json
import os
import pathlib
import uuid

import pytest

yaml = pytest.importorskip("yaml")
ROOT = pathlib.Path(__file__).resolve().parents[2]
os.environ.setdefault("TRIAD_SCHEMA_DIR", str(ROOT / "integration/schemas"))
os.environ.setdefault("TRIAD_SEED_ASSETS", str(ROOT / "integration/mocks/assets.json"))
os.environ.setdefault("TRIAD_CATALOGUE", str(ROOT / "grc/standards/catalogue.json"))

from fastapi.testclient import TestClient  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402

from grc.app.main import app  # noqa: E402

DOC = yaml.safe_load((ROOT / "integration/openapi/cyber-pulse-openapi.yaml").read_text(encoding="utf-8"))
client = TestClient(app)


def _operations(spec: dict) -> set:
    return {(path, method) for path, ops in spec["paths"].items() for method in ops}


def _check(path: str, method: str, response) -> None:
    documented = DOC["paths"][path][method]["responses"]
    assert str(response.status_code) in documented, f"{response.status_code} is not documented for {path}"
    schema = documented[str(response.status_code)]["content"]["application/json"]["schema"]
    Draft202012Validator({**schema, "components": DOC["components"]}).validate(response.json())


def test_documented_and_real_operations_are_the_same():
    assert _operations(DOC) == _operations(app.openapi())


def _event(name: str) -> dict:
    event = json.loads((ROOT / "integration/mocks" / name).read_text(encoding="utf-8"))
    event["event_id"] = str(uuid.uuid4())
    return event


@pytest.mark.parametrize("path,mock", [("/api/v1/findings", "finding_chain.json"),
                                       ("/api/v1/incidents", "incident.json")])
def test_ingest_replies_match_the_contract(path, mock):
    event = _event(mock)
    for body in (event, event, {**copy.deepcopy(event), "payload": {}}):   # new, duplicate, invalid
        _check(path, "post", client.post(path, json=body))
    _check(path, "get", client.get(path))


@pytest.mark.parametrize("path", ["/api/v1/assets/profile", "/api/v1/risk/register", "/api/v1/risk/acceptances",
                                  "/api/v1/csirt/escalation", "/api/v1/csirt/escalation?severity=high",
                                  "/api/v1/governance/ai-models", "/api/v1/governance/policy-hierarchy"])
def test_read_replies_match_the_contract(path):
    _check(path.split("?")[0], "get", client.get(path))


def test_write_replies_match_the_contract():
    ingest, accept = "/api/v1/compliance/ingest-document", "/api/v1/risk/acceptance"
    approve = accept + "/{acceptance_id}/approve"
    _check(ingest, "post", client.post(ingest, json={"document": "Article 1. Operators shall require MFA."}))
    _check(ingest, "post", client.post(ingest, json={}))
    _check("/api/v1/governance/sla-audit", "post",
           client.post("/api/v1/governance/sla-audit", json={"clause": "respond promptly"}))
    _check(accept, "post", client.post(accept, json={}))
    pending = client.post(accept, json={"risk_id": "R-1"})
    _check(accept, "post", pending)
    url = f"{accept}/{pending.json()['acceptance_id']}/approve"
    _check(approve, "post", client.post(url, json={"approved_by": "x", "role": "intern"}))
    _check(approve, "post", client.post(url, json={"approved_by": "x", "role": "CISO"}))
    _check(approve, "post", client.post(f"{accept}/RA-9999/approve", json={}))
