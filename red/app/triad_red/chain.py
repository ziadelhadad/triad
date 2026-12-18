"""Chain executor (R-CHN-02, R-VER-05): runs an ordered list of steps, verifying each with an
oracle before moving on. If a step cannot be verified, the chain stops and the finding is
reported with its true status (partial / rejected_unverified) — never inflated."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .findings import Finding, Step
from .oracles import Proof
from .state import AgentState, Attempt


@dataclass
class StepSpec:
    action: str
    cwe_id: str
    mitre_technique_id: str | None
    # run(state) -> (request_dict, Proof, carried_out) where carried_out updates state.carried
    run: Callable[[AgentState], tuple[dict, Proof, dict]]
    state_carried: list[str]


def execute_chain(state: AgentState, specs: list[StepSpec], *, stop_on_fail: bool = True) -> list[Step]:
    steps: list[Step] = []
    for i, spec in enumerate(specs, start=1):
        request, proof, carried = spec.run(state)
        state.carried.update(carried)
        state.record(Attempt(spec.action, request.get("url", state.base_url),
                             str(request.get("body", "")), proof.verified, proof.evidence))
        steps.append(Step(
            step=i, action=spec.action, cwe_id=spec.cwe_id,
            mitre_technique_id=spec.mitre_technique_id,
            verified=proof.verified, oracle=proof.oracle, evidence=proof.evidence,
            request=request, state_carried=spec.state_carried,
        ))
        if not proof.verified and stop_on_fail:
            break
    return steps


def build_finding(state: AgentState, steps: list[Step], *, title: str, domain: str,
                  cwe_id: str, stride: str, mitre: str, cvss_vector: str, cvss_score: float) -> Finding:
    return Finding(
        target_asset=state.target_asset, exercise_run_id=state.exercise_run_id,
        title=title, domain=domain, cwe_id=cwe_id, stride_category=stride,
        mitre_technique_id=mitre, cvss_vector=cvss_vector, cvss_score=cvss_score, steps=steps,
    )
