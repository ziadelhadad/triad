"""GRC Pillar I governance gaps (G-ING-03, G-ING-04) and SLA audit (G-BIA-04).

- generate_policy_hierarchy: turn a control/requirement into the executive-mandate -> policy ->
  standard -> procedure tiers the handout asks for (policy hierarchy generation).
- AIModelRegister: ISO/IEC 42001 governance of the platform's own Red/Blue AI models — purpose,
  data, autonomy boundary, human oversight, risk tier and model-risk notes.
- audit_sla: flag vague / unenforceable third-party SLA terms before they are relied on in a BIA.

Deterministic and dependency-light so it runs offline and is testable; an LLM may draft the prose
but the structure and the audit rules here are what the platform guarantees.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field


@dataclass
class PolicyTier:
    level: str          # executive_mandate | policy | standard | procedure
    title: str
    statement: str
    owner_role: str


def generate_policy_hierarchy(control_id: str, title: str, text: str,
                              framework: str = "ISO27001") -> list[dict]:
    """Derive a four-tier policy hierarchy from one control (G-ING-03). The wording is templated
    from the control so every tier traces back to it (requirement -> policy -> procedure)."""
    topic = title.strip().rstrip(".")
    tiers = [
        PolicyTier("executive_mandate", f"{topic} — Executive Mandate",
                   f"The organization shall establish and maintain controls for {topic.lower()} "
                   f"in line with {framework} {control_id}. The Board holds the CISO accountable.",
                   "Board / CEO"),
        PolicyTier("policy", f"{topic} Policy",
                   f"It is the policy of the organization that {text.strip().rstrip('.').lower()}.",
                   "CISO"),
        PolicyTier("standard", f"{topic} Standard",
                   f"Systems in scope must meet measurable requirements implementing {control_id} "
                   f"(configuration baselines, logging, review cadence).",
                   "Security Architect"),
        PolicyTier("procedure", f"{topic} Procedure",
                   f"Step-by-step operational instructions to satisfy the {topic} Standard, with "
                   f"evidence captured for audit and mapped to {framework} {control_id}.",
                   "System / Service Owner"),
    ]
    return [asdict(t) | {"traces_to": f"{framework}:{control_id}"} for t in tiers]


@dataclass
class AIModelEntry:
    model_id: str
    system: str                 # red | blue | grc
    purpose: str
    provider: str
    data_classification: str    # synthetic-only, etc.
    autonomy_boundary: str      # what it may NOT do without a human / an oracle
    human_oversight: str
    iso42001_risk_tier: str     # low | limited | high
    model_risks: list[str] = field(default_factory=list)


def default_ai_model_register() -> list[dict]:
    """The platform's own AI components, governed under ISO/IEC 42001 (G-ING-04). This is the
    register a GRC assessor would review — Cyber Pulse governs the AI it ships, not just the enterprise's."""
    entries = [
        AIModelEntry(
            "red-planner", "red",
            "Prioritise and plan attack vectors; propose payloads (never confirms exploitation).",
            "pluggable (Groq/OpenAI/Ollama); offline EchoLLM fallback", "synthetic lab data only",
            "May not decide an exploit succeeded — a deterministic oracle must verify every step; "
            "may only touch allow-listed lab targets.",
            "Human reviews findings; all traffic allow-list-enforced and rate-limited.", "high",
            ["hallucinated findings (mitigated by oracles)", "prompt injection of the planner",
             "scope violation (mitigated by hard-coded allowlist)"]),
        AIModelEntry(
            "blue-ml", "blue",
            "Behavioural anomaly/classification over telemetry windows with SHAP explanations.",
            "scikit-learn (IsolationForest + RandomForest), local", "synthetic labeled data only",
            "May not auto-contain tier-1/2 assets or disable accounts without human approval.",
            "HITL approval gate for high-impact actions; every alert carries an explanation.", "high",
            ["false positives causing self-DoS (FPR-capped threshold)", "concept drift (drift.py)",
             "evasion by low-and-slow attacks (documented blind spot)"]),
        AIModelEntry(
            "grc-mapping", "grc",
            "RAG retrieval + relationship classification across control frameworks.",
            "pluggable embeddings; lexical fallback", "public/paraphrased standards only",
            "May not auto-accept risk or commit a control mapping as authoritative without review.",
            "Analyst confirms mappings; conflicts routed to a human; evidence spans cited.", "limited",
            ["incorrect mapping (mitigated by cited evidence + human review)",
             "over-confidence on unseen frameworks"]),
    ]
    return [asdict(e) for e in entries]


# --- SLA audit (G-BIA-04) ----------------------------------------------------
_VAGUE_TERMS = [
    (r"\b(reasonable|commercially reasonable|best effort|best endeavou?rs|as soon as possible|asap|"
     r"timely|promptly|from time to time|periodically|where practicable|industry standard)\b",
     "vague/unenforceable term — no measurable commitment"),
    (r"\b(may|might|endeavou?r to|aim to|strive to|intend to)\b",
     "non-binding language — not an enforceable obligation"),
]
_MEASURABLE = re.compile(
    r"(\d+(\.\d+)?\s?%|\b\d+\s?(second|sec|minute|min|hour|hr|day|business day|month)s?\b|24/7|rto|rpo|mtd)",
    re.I)


def audit_sla(clause: str) -> dict:
    """Flag vague or unenforceable SLA language and whether a measurable commitment is present."""
    findings = []
    low = clause.lower()
    for pattern, reason in _VAGUE_TERMS:
        for m in re.finditer(pattern, low):
            findings.append({"term": m.group(0), "issue": reason})
    has_metric = bool(_MEASURABLE.search(clause))
    enforceable = has_metric and not findings
    recommendation = ("Acceptable: has a measurable, bounded commitment." if enforceable else
                      "Rewrite with a specific metric (e.g. 99.9% uptime; restore within 4 hours; "
                      "RPO 15 minutes) and binding language ('shall', not 'may'/'reasonable').")
    return {"clause": clause, "has_measurable_commitment": has_metric,
            "vague_terms": findings, "enforceable": enforceable,
            "recommendation": recommendation}
