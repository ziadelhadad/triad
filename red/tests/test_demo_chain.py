import json
import pathlib

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from red.app.triad_red.demo_chain import run_demo
from red.app.triad_red.sarif import to_sarif

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "integration/schemas"


def _reg():
    pairs = []
    for p in SCHEMAS.glob("*.schema.json"):
        doc = json.loads(p.read_text()); res = Resource.from_contents(doc)
        pairs += [(doc["$id"], res), (p.name, res)]
    return Registry().with_resources(pairs)


def test_demo_chain_fully_verified_and_schema_valid():
    f = run_demo()
    assert f.verified and len(f.steps) == 3
    # state was carried between links
    assert all(s.verified for s in f.steps)
    v = Draft202012Validator(json.loads((SCHEMAS / "finding.schema.json").read_text()),
                             registry=_reg(), format_checker=FormatChecker())
    v.validate(f.to_payload())
    assert "chain" in f.to_payload()


def test_demo_sarif_valid_shape():
    sarif = to_sarif([run_demo()])
    assert sarif["runs"][0]["results"][0]["codeFlows"]
