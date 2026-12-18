"""Finding + chain data model and ID generation. Mirrors integration/schemas/finding.schema.json."""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone


def _hex(n: int) -> str:
    return secrets.token_hex(n // 2).upper()


def new_finding_id() -> str:
    return f"FND-{_hex(12)}"


def new_exercise_run_id() -> str:
    return f"EXR-{datetime.now(timezone.utc):%Y%m%d}-{_hex(4)}"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class Step:
    step: int
    action: str
    cwe_id: str
    verified: bool
    oracle: str
    evidence: str
    request: dict
    mitre_technique_id: str | None = None
    state_carried: list[str] = field(default_factory=list)

    def to_poc(self) -> dict:
        return {"request": self.request, "oracle": self.oracle, "evidence": self.evidence}

    def to_schema(self) -> dict:
        d = {"step": self.step, "action": self.action, "cwe_id": self.cwe_id,
             "state_carried": self.state_carried, "verified": self.verified, "poc": self.to_poc()}
        if self.mitre_technique_id:
            d["mitre_technique_id"] = self.mitre_technique_id
        return d


@dataclass
class Finding:
    target_asset: str
    exercise_run_id: str
    title: str
    domain: str
    cwe_id: str
    stride_category: str
    mitre_technique_id: str
    cvss_vector: str
    cvss_score: float
    steps: list[Step] = field(default_factory=list)
    finding_id: str = field(default_factory=new_finding_id)
    observed_at: str = field(default_factory=_now)

    @property
    def verified(self) -> bool:
        """A finding counts as verified only if it has ≥1 step and every step is verified
        (R-VER-05: each link proven before the chain is complete)."""
        return bool(self.steps) and all(s.verified for s in self.steps)

    @property
    def exploit_status(self) -> str:
        if self.verified:
            return "verified"
        if any(s.verified for s in self.steps):
            return "partial"
        return "rejected_unverified"

    def to_payload(self) -> dict:
        last = self.steps[-1] if self.steps else None
        payload = {
            "finding_id": self.finding_id,
            "exercise_run_id": self.exercise_run_id,
            "target_asset": self.target_asset,
            "title": self.title,
            "domain": self.domain,
            "cwe_id": self.cwe_id,
            "stride_category": self.stride_category,
            "mitre_technique_id": self.mitre_technique_id,
            "cvss_vector": self.cvss_vector,
            "cvss_score": self.cvss_score,
            "exploit_status": self.exploit_status,
            "assurance": "verified" if self.verified else "ai_generated",
            "observed_at": self.observed_at,
        }
        if last:
            payload["verified_poc"] = last.to_poc()
        if len(self.steps) > 1:
            payload["chain"] = [s.to_schema() for s in self.steps]
        return payload

    def to_event(self, producer_version: str = "red-agent 0.1.0") -> dict:
        import uuid
        return {
            "schema_version": "1.0",
            "event_id": str(uuid.uuid4()),
            "event_type": "red.finding",
            "source": "red",
            "produced_at": _now(),
            "exercise_run_id": self.exercise_run_id,
            "provenance": {"producer_version": producer_version, "derived_from": [self.target_asset]},
            "payload": self.to_payload(),
        }
