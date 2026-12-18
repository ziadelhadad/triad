"""SARIF 2.1.0 export (R-INT-03, R-INT-04). A chained finding is represented as a SARIF
result with codeFlows: one threadFlowLocation per verified step, so the sequence survives
export rather than collapsing to a single flat record."""
from __future__ import annotations

from .findings import Finding

SARIF_VERSION = "2.1.0"
SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"


def _rule(f: Finding) -> dict:
    return {
        "id": f.cwe_id,
        "name": f.title,
        "properties": {"stride": f.stride_category, "mitre": f.mitre_technique_id,
                       "security-severity": str(f.cvss_score)},
    }


def _result(f: Finding) -> dict:
    loc = {"physicalLocation": {"artifactLocation": {"uri": f.target_asset}}}
    result = {
        "ruleId": f.cwe_id,
        "level": "error" if f.cvss_score >= 7 else "warning",
        "message": {"text": f"{f.title} — {f.exploit_status}"},
        "locations": [loc],
        "properties": {
            "finding_id": f.finding_id,
            "exercise_run_id": f.exercise_run_id,
            "cvss_vector": f.cvss_vector,
            "exploit_status": f.exploit_status,
            "assurance": "verified" if f.verified else "ai_generated",
        },
    }
    if len(f.steps) > 1:
        result["codeFlows"] = [{
            "threadFlows": [{
                "locations": [
                    {"location": {
                        "physicalLocation": {"artifactLocation": {"uri": s.request.get("url", f.target_asset)}},
                        "message": {"text": f"step {s.step}: {s.action} [{s.oracle}] {s.evidence}"},
                    },
                     "properties": {"verified": s.verified, "cwe": s.cwe_id,
                                    "state_carried": s.state_carried}}
                    for s in f.steps
                ]
            }]
        }]
    return result


def to_sarif(findings: list[Finding]) -> dict:
    return {
        "$schema": SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {"name": "triad-red", "version": "0.1.0",
                                "rules": [_rule(f) for f in findings]}},
            "results": [_result(f) for f in findings],
        }],
    }
