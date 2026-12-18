import json
import pathlib

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from red.app.triad_red.findings import Finding, Step, new_exercise_run_id
from red.app.triad_red.sarif import to_sarif

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "integration/schemas"


def _registry():
    pairs = []
    for p in SCHEMAS.glob("*.schema.json"):
        doc = json.loads(p.read_text())
        res = Resource.from_contents(doc)
        pairs += [(doc["$id"], res), (p.name, res)]
    return Registry().with_resources(pairs)


REG = _registry()


def _finding(verified_steps, total_steps):
    steps = [Step(step=i + 1, action=f"step{i+1}", cwe_id="CWE-79",
                  verified=(i < verified_steps), oracle="browser_callback",
                  evidence="cb", request={"method": "POST", "url": "http://nilecart-shop:3000/x"},
                  state_carried=["cookie"])
             for i in range(total_steps)]
    return Finding(target_asset="AST-WEB-SHOP", exercise_run_id=new_exercise_run_id(),
                   title="t", domain="web_session", cwe_id="CWE-840", stride_category="Tampering",
                   mitre_technique_id="T1190", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N",
                   cvss_score=8.7, steps=steps)


def test_fully_verified_chain_is_verified_and_schema_valid():
    f = _finding(3, 3)
    assert f.verified and f.exploit_status == "verified"
    payload = f.to_payload()
    assert len(payload["chain"]) == 3
    v = Draft202012Validator(json.loads((SCHEMAS / "finding.schema.json").read_text()),
                             registry=REG, format_checker=FormatChecker())
    v.validate(payload)


def test_partial_chain_not_verified():
    f = _finding(2, 3)
    assert not f.verified and f.exploit_status == "partial"


def test_unverified_is_rejected_status():
    f = _finding(0, 2)
    assert f.exploit_status == "rejected_unverified"


def test_event_envelope_valid():
    f = _finding(3, 3)
    event = f.to_event()
    v = Draft202012Validator({"$ref": "https://triad.local/schemas/v1/common.schema.json#/$defs/envelope"},
                             registry=REG, format_checker=FormatChecker())
    v.validate(event)


def test_sarif_chain_has_codeflow_per_step():
    sarif = to_sarif([_finding(3, 3)])
    assert sarif["version"] == "2.1.0"
    flow = sarif["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(flow) == 3
