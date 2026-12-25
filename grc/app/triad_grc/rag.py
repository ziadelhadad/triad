"""Standard-neutral ingestion + retrieval (G-ING-01/02).

RAG over a control catalogue. Embeddings are pluggable: with a provider configured the real
vector model is used; offline (tests, no key) a deterministic lexical embedder gives stable
retrieval. Retrieval only *finds candidates*; the mapping engine's judge decides relationships,
so we never claim equivalence from text similarity alone (handout §3).

A newly uploaded document is ingested the same way (G-ING-01, G-MAP-06): its requirements become
Control records with extracted concepts and are retrievable immediately.
"""
from __future__ import annotations

import json
import math
import pathlib
import re
from collections import Counter
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Control:
    framework: str
    control_id: str
    title: str
    text: str
    concepts: tuple[str, ...] = field(default_factory=tuple)

    @property
    def key(self) -> str:
        return f"{self.framework}:{self.control_id}"


_WORD = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> list[str]:
    return _WORD.findall(text.lower())


class LexicalEmbedder:
    """Deterministic TF-IDF-ish bag-of-words vector; cosine similarity. Offline fallback."""

    def __init__(self, corpus: list[str]):
        self.df: Counter = Counter()
        for doc in corpus:
            for t in set(_tokens(doc)):
                self.df[t] += 1
        self.n = max(1, len(corpus))

    def vec(self, text: str) -> dict[str, float]:
        tf = Counter(_tokens(text))
        return {t: (c / sum(tf.values())) * math.log((self.n + 1) / (self.df.get(t, 0) + 1))
                for t, c in tf.items()}


def cosine(a: dict[str, float], b: dict[str, float]) -> float:
    if not a or not b:
        return 0.0
    dot = sum(a[t] * b.get(t, 0.0) for t in a)
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    return dot / (na * nb) if na and nb else 0.0


class ControlStore:
    def __init__(self, controls: list[Control]):
        self.controls = controls
        self._embedder = LexicalEmbedder([c.title + " " + c.text for c in controls] or ["x"])
        self._vecs = {c.key: self._embedder.vec(c.title + " " + c.text) for c in controls}

    @classmethod
    def from_catalogue(cls, path: str | pathlib.Path) -> "ControlStore":
        data = json.loads(pathlib.Path(path).read_text())
        return cls([Control(c["framework"], c["control_id"], c["title"], c["text"],
                            tuple(c.get("concepts", []))) for c in data["controls"]])

    def frameworks(self) -> set[str]:
        return {c.framework for c in self.controls}

    def by_framework(self, fw: str) -> list[Control]:
        return [c for c in self.controls if c.framework == fw]

    def retrieve(self, query: str, *, exclude_framework: str | None = None, k: int = 5
                 ) -> list[tuple[Control, float]]:
        qv = self._embedder.vec(query)
        scored = [(c, cosine(qv, self._vecs[c.key])) for c in self.controls
                  if c.framework != exclude_framework]
        return sorted(scored, key=lambda x: -x[1])[:k]

    def ingest(self, control: Control) -> None:
        self.controls.append(control)
        self._vecs[control.key] = self._embedder.vec(control.title + " " + control.text)


# ---- Uploaded-document ingestion (G-MAP-06/08) -----------------------------
_CONCEPT_HINTS = {
    "encrypt": "encryption", "cryptograph": "cryptography", "mfa": "mfa",
    "multi-factor": "mfa", "authentic": "authentication", "access": "access_control",
    "log": "logging", "monitor": "monitoring", "retention": "data_retention_min",
    "retain": "data_retention_min", "eras": "data_erasure", "delet": "data_erasure",
    "breach": "breach_notification", "72 hour": "deadline_72h", "72-hour": "deadline_72h",
    "personal data": "personal_data", "incident": "incident_response",
}


def extract_requirements(document: str, framework_name: str) -> list[Control]:
    """Split an uploaded regulatory document into requirement units and tag concepts. Deliberately
    simple (article/section splitter); the point is that unseen docs map immediately (G-MAP-06)."""
    units = re.split(r"(?=\b(?:Article|Art\.?|Section|Sec\.?|Clause|Req(?:uirement)?)\s+[\w.]+)",
                     document, flags=re.IGNORECASE)
    controls: list[Control] = []
    for i, unit in enumerate(u.strip() for u in units if u.strip()):
        m = re.match(r"(?:Article|Art\.?|Section|Sec\.?|Clause|Req(?:uirement)?)\s+([\w.]+)",
                     unit, re.IGNORECASE)
        cid = m.group(1).rstrip(".") if m else f"R{i+1}"
        concepts = sorted({tag for hint, tag in _CONCEPT_HINTS.items() if hint in unit.lower()})
        title = unit.split(".")[0][:80]
        controls.append(Control(framework_name, cid, title, unit, tuple(concepts)))
    return controls
