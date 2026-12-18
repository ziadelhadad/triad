"""Cross-framework mapping & compliance-intelligence engine (G-MAP-01..09).

For a pair of controls the engine classifies the relationship and gives a rationale with evidence
(the shared/absent concepts and the clause text), rather than asserting equivalence from text
overlap. Concept tags are the semantic layer; lexical similarity is only a tie-breaker and is
reported separately so a reviewer can see it was not the basis of the claim.

Relationship types (G-MAP-02): equivalent, overlapping, partial, framework_specific.
Supports many-to-many (G-MAP-03), gap detection (G-MAP-05), conflict detection (G-MAP-09),
and traceability (G-MAP-07).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .rag import Control, ControlStore, cosine

# Concept pairs that are genuinely in tension (not mere non-overlap) — conflicting obligations.
CONFLICTS = [
    ("data_erasure", "data_retention_min",
     "A right-to-erasure obligation can conflict with a mandated minimum-retention obligation: "
     "the same personal data cannot be both deleted on request and retained for a fixed minimum."),
]


@dataclass
class Mapping:
    source: str          # Control.key
    target: str
    relationship: str    # equivalent | overlapping | partial | framework_specific
    shared_concepts: list[str]
    rationale: str
    lexical_similarity: float
    evidence: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"source": self.source, "target": self.target, "relationship": self.relationship,
                "shared_concepts": self.shared_concepts, "rationale": self.rationale,
                "lexical_similarity": round(self.lexical_similarity, 3), "evidence": self.evidence}


@dataclass
class Conflict:
    source: str
    target: str
    reason: str
    concepts: tuple[str, str]


def _classify(a: Control, b: Control) -> tuple[str, list[str]] | None:
    sa, sb = set(a.concepts), set(b.concepts)
    shared = sorted(sa & sb)
    if not shared:
        return None
    jaccard = len(sa & sb) / len(sa | sb)
    if sa == sb:
        rel = "equivalent"
    elif jaccard >= 0.5:
        rel = "overlapping"
    else:
        rel = "partial"
    return rel, shared


class MappingEngine:
    def __init__(self, store: ControlStore):
        self.store = store

    def map_control(self, control: Control, target_framework: str) -> list[Mapping]:
        out: list[Mapping] = []
        for cand in self.store.by_framework(target_framework):
            res = _classify(control, cand)
            if not res:
                continue
            rel, shared = res
            lex = cosine(self.store._embedder.vec(control.text),
                         self.store._embedder.vec(cand.text))
            rationale = (f"{control.key} and {cand.key} both address {', '.join(shared)}; "
                         f"classified {rel} by concept overlap"
                         f"{' (identical concept set)' if rel == 'equivalent' else ''}. "
                         f"Lexical similarity {lex:.2f} is reported for transparency, not used as the basis.")
            out.append(Mapping(control.key, cand.key, rel, shared, rationale, lex,
                               evidence={"source_text": control.text, "target_text": cand.text}))
        return sorted(out, key=lambda m: (-len(m.shared_concepts), -m.lexical_similarity))

    def map_frameworks(self, source_fw: str, target_fw: str) -> list[Mapping]:
        out = []
        for c in self.store.by_framework(source_fw):
            out += self.map_control(c, target_fw)
        return out

    def gaps(self, source_fw: str, target_fw: str) -> list[dict]:
        """Concepts covered by source framework but not satisfied by any target control (G-MAP-05)."""
        target_concepts = {con for c in self.store.by_framework(target_fw) for con in c.concepts}
        out = []
        for c in self.store.by_framework(source_fw):
            missing = sorted(set(c.concepts) - target_concepts)
            if missing:
                out.append({"control": c.key, "unmet_concepts": missing,
                            "note": f"{c.key} addresses {missing} with no counterpart in {target_fw}"})
        return out

    def conflicts(self, frameworks: list[str] | None = None) -> list[Conflict]:
        controls = [c for c in self.store.controls
                    if frameworks is None or c.framework in frameworks]
        out: list[Conflict] = []
        for i, a in enumerate(controls):
            for b in controls[i + 1:]:
                if a.framework == b.framework:
                    continue
                for ca, cb, reason in CONFLICTS:
                    if (ca in a.concepts and cb in b.concepts) or (cb in a.concepts and ca in b.concepts):
                        out.append(Conflict(a.key, b.key, reason, (ca, cb)))
        return out

    def trace(self, control_key: str, target_framework: str) -> dict:
        """Requirement -> mapped controls -> gaps, for an auditable trace (G-MAP-07)."""
        control = next((c for c in self.store.controls if c.key == control_key), None)
        if not control:
            raise KeyError(control_key)
        mappings = self.map_control(control, target_framework)
        return {"requirement": control.key, "title": control.title,
                "maps_to": [m.as_dict() for m in mappings],
                "fully_covered": any(m.relationship in {"equivalent", "overlapping"} for m in mappings)}
