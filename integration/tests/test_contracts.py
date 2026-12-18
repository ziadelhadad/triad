"""Contract tests: every mock payload must validate against the shared v1 schemas.

Run: python -m pytest integration/tests -q
"""
import json
import pathlib

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"
MOCKS = ROOT / "mocks"


def _registry() -> Registry:
    resources = []
    for path in SCHEMAS.glob("*.schema.json"):
        doc = json.loads(path.read_text())
        res = Resource.from_contents(doc)
        resources.append((doc["$id"], res))
        resources.append((path.name, res))
    return Registry().with_resources(resources)


REGISTRY = _registry()


def validator(name: str) -> Draft202012Validator:
    schema = json.loads((SCHEMAS / name).read_text())
    return Draft202012Validator(schema, registry=REGISTRY, format_checker=FormatChecker())


def envelope_validator() -> Draft202012Validator:
    schema = {"$ref": "https://triad.local/schemas/v1/common.schema.json#/$defs/envelope"}
    return Draft202012Validator(schema, registry=REGISTRY, format_checker=FormatChecker())


def test_asset_profiles_valid():
    v = validator("asset_profile.schema.json")
    for asset in json.loads((MOCKS / "assets.json").read_text()):
        v.validate(asset)


@pytest.mark.parametrize("mock,schema", [
    ("finding_chain.json", "finding.schema.json"),
    ("incident.json", "incident.schema.json"),
])
def test_event_mocks_valid(mock, schema):
    event = json.loads((MOCKS / mock).read_text())
    envelope_validator().validate(event)
    validator(schema).validate(event["payload"])


def test_chain_steps_are_ordered_and_all_verified():
    finding = json.loads((MOCKS / "finding_chain.json").read_text())["payload"]
    steps = [s["step"] for s in finding["chain"]]
    assert steps == list(range(1, len(steps) + 1))
    assert all(s["verified"] for s in finding["chain"])


def test_incident_without_explanation_is_rejected():
    incident = json.loads((MOCKS / "incident.json").read_text())["payload"]
    incident.pop("explanation")
    assert list(validator("incident.schema.json").iter_errors(incident)), \
        "an incident with only a confidence score must not validate"


def test_unknown_asset_id_format_is_rejected():
    asset = json.loads((MOCKS / "assets.json").read_text())[0]
    asset["asset_id"] = "web-shop"
    assert list(validator("asset_profile.schema.json").iter_errors(asset))


def test_findings_reference_known_assets():
    known = {a["asset_id"] for a in json.loads((MOCKS / "assets.json").read_text())}
    finding = json.loads((MOCKS / "finding_chain.json").read_text())["payload"]
    incident = json.loads((MOCKS / "incident.json").read_text())["payload"]
    assert finding["target_asset"] in known
    assert incident["target_asset"] in known
