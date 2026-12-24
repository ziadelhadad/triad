# CNC 419 — IT Security and Risk Management
## Standard-Neutral, AI-Powered GRC & Resilience Platform

**Project:** TRIAD — An Integrated AI-Driven Red–Blue–GRC Cybersecurity Platform
**Course:** CNC 419 · Section 2 · **Instructor:** Dr. Muhammad Hataba · E-JUST

**Team**

| Name | Student ID | Role on this module |
|---|---|---|
| Roqaia Ashraf Shehab | 320230125 | **Lead** — RAG ingestion, cross-framework mapping & conflict engine, ISO 42001 |
| Raneen Mohamed | 320230121 | Risk engine, treatment optimizer, BIA validator, AAR & dashboard |
| Zeyad Mahmoud Elhadad | 320230091 | Review — mapping rationale |
| Habiba Mahmoud Shehata | 320230107 | — |
| Khaled Hassan Ezz | 320230103 | Integration — API, risk-update logic |

> **Draft note (remove before submission).** First draft from the working codebase. `[SCREENSHOT: …]`
> and `[TEAM: …]` as in the other reports. Target 8–10 pages after screenshots.

---

## 1. Overview & Strategic Vision

GRC is the decision-making hub that aligns business objectives with live security telemetry. We built
a **standard-neutral** platform that ingests any uploaded regulatory document, maps controls across
frameworks with explainable rationale, scores risk with a pluggable methodology that updates live
from Red and Blue events, optimises treatment under a budget, validates business-continuity maths,
and generates after-action reviews — with every AI output traceable to evidence.

Pre-loaded frameworks: ISO/IEC 27001, ISO/IEC 42001, PCI-DSS, GDPR, NIST SP 800 family, and Egypt's
PDPL (Law 151/2020).

## 2. Architecture

Modules (`grc/app/`): `main.py` (API) · `triad_grc/rag.py` (ingestion/retrieval) ·
`triad_grc/mapping.py` (cross-framework engine) · `triad_grc/risk.py` (ISRM) · `triad_grc/bia.py`
(business impact) · `triad_grc/optimizer.py` (treatment) · `triad_grc/aar.py` (post-incident) ·
`triad_grc/threat_model.py` (STRIDE/SPOF).

`[SCREENSHOT: architecture diagram]`

## 3. Pillar I — Standard-neutral ingestion & multi-framework governance

- **Dynamic regulatory ingestion.** `rag.py` builds a RAG store over a concept-tagged control
  catalogue; embeddings are pluggable (a real vector model when configured, a deterministic lexical
  fallback offline). An uploaded regulatory document is split into requirement units, concept-tagged
  and made retrievable immediately (`extract_requirements`), so an unseen standard is mapped at once.
- **Policy hierarchy.** `governance.generate_policy_hierarchy` turns any control into the four tiers
  an auditor expects — executive mandate → policy → standard → procedure — each tier tracing back to
  the source control (e.g. `ISO27001:A.9.4`). Exposed at `GET /api/v1/governance/policy-hierarchy`.
- **AI model governance (ISO 42001).** `governance.default_ai_model_register` is the register of the
  platform's **own** AI — the Red planner, the Blue ML detector and the GRC mapping model — each with
  purpose, data classification (synthetic-only), **autonomy boundary** (the Red planner may never
  declare an exploit succeeded without a deterministic oracle; the Blue model may not auto-contain a
  tier-1/2 asset without human approval), human-oversight mechanism, ISO 42001 risk tier and model
  risks. TRIAD governs the AI it ships, not only the enterprise. At `GET /api/v1/governance/ai-models`.

## 4. Cross-Framework Mapping & Compliance Intelligence Engine (Section 3) — independently graded

`mapping.py` classifies each control pair as **equivalent / overlapping / partial /
framework-specific** based on shared **concept tags**, and attaches a **rationale and the clause
evidence**. Lexical similarity is computed and reported **separately**, explicitly *not* used as the
basis for the claim — directly meeting the "must not rely on keyword similarity alone" requirement.
The engine supports many-to-many relationships, gap detection (concepts covered by one framework
with no counterpart in another), and an auditable requirement → control trace.

**Conflict detection.** The engine flags genuinely conflicting obligations to a human rather than
silently choosing a side. The implemented example is the **GDPR right-to-erasure (Art. 17) vs PDPL
minimum-retention (Art. 7)** tension: the same personal data cannot be both deleted on request and
retained for a mandated minimum.

`[SCREENSHOT: a mapping result with rationale]`
`[SCREENSHOT: the flagged GDPR-vs-PDPL conflict]`
`[SCREENSHOT: uploading an unseen document and mapping its requirements]`

## 5. Pillar II — Risk assessment & dynamic threat modeling

- **Pluggable ISRM.** `risk.py` implements ISO 27005 / NIST SP 800-30 and OCTAVE-Allegro on one
  comparable 0–25 scale; the analyst selects the methodology.
- **AI-assisted threat modeling.** `threat_model.py` performs STRIDE classification and detects
  Single Points of Failure from the asset dependency graph (e.g. the shared database many services
  depend on).
- **Dynamic inherent & residual risk.** A **verified** Red finding raises likelihood (more for a
  multi-step chain); a Blue containment/patch lowers residual risk. Scores are recomputed, never
  hand-edited, and every change records a human-readable driver.

`[SCREENSHOT: the risk register updating live as a finding then a containment arrive]`

## 6. Pillar III — Budget-constrained treatment optimizer

`optimizer.py` supports all four strategies (Mitigate, Transfer, Avoid, Accept) and solves an exact
0/1 knapsack to pick the highest total risk reduction within a hard budget. Risks it cannot afford to
treat are surfaced as **Accept**, which requires a named Risk Owner / CISO sign-off.

`[SCREENSHOT: optimiser output — chosen safeguards, total cost vs budget, accepted risks]`

## 7. Pillar IV — BIA, contingency & post-incident governance

- **BIA maths (corrected).** `bia.py` validates **RTO + WRT ≤ MTD** and validates **RPO** as a
  **separate** data-loss bound — neither left as a placeholder.
- **Resumption strategy.** Recommends Cold/Warm/Hot/Mirrored/Shared by RTO and budget.
- **Crisis & breach notification.** The AAR includes the GDPR 72-hour and PDPL reporting deadlines.
- **Automated AAR.** `aar.py` ingests the Blue incident timeline (MTTD/MTTC/MTTR) and produces a
  structured review with policy actions that feed back into controls.
- **Third-party SLA audit.** `governance.audit_sla` (`POST /api/v1/governance/sla-audit`) flags
  vague/unenforceable supplier-SLA language ("commercially reasonable efforts", "promptly") and
  reports whether a *measurable* commitment (uptime %, RTO/RPO, bounded response time) is present —
  so an SLA is validated before a BIA relies on it for a recovery assumption.

`[SCREENSHOT: a BIA validation showing both constraints]`
`[SCREENSHOT: a generated AAR with the 72-hour deadline]`

## 8. Cross-Course Integration (Section 4)

GRC serves `GET /api/v1/assets/profile`, `POST /api/v1/findings` and `POST /api/v1/incidents`. The
API validates every payload against the shared schemas and is idempotent on `event_id`. Asset
criticality flows to Red and Blue; verified findings and incidents flow back and drive the live risk
recalculation shown in Pillar II.

`[SCREENSHOT: the API serving a profile and accepting/deduplicating a finding]`

## 9. Guardrails (Section 5)

All asset registers, financials, SLAs and incident records are synthetic; AI-generated mappings,
risk assessments and reviews are traceable to evidence and flagged for human review where the
decision carries material impact (the `assurance` field: ai_generated / verified / human_approved).

## 10. Evaluation & Testing

27 GRC unit tests cover the risk maths (both methodologies, finding/containment updates), the BIA
inequality in both directions, the knapsack's optimality and sign-off surfacing, the AAR, SPOF
detection, cross-framework retrieval and mapping, the GDPR/PDPL conflict, gap detection, and ingesting
an unseen document. `[SCREENSHOT: pytest run.]`

## 11. Deployment & User Guide
```bash
cp .env.example .env && docker compose up --build
curl http://127.0.0.1:8019/api/v1/assets/profile
python -m pytest grc -q
```

## 12. Division of Work
GRC is led jointly by Roqaia (compliance / mapping) and Raneen (risk / BIA). Each member can explain
and defend their part in the oral examination.

| Member | ID | CNC 419 contribution |
|---|---|---|
| **Roqaia Ashraf Shehab** (compliance lead) | 320230125 | RAG ingestion and the control catalogue, cross-framework mapping engine with rationale/evidence, gap and conflict detection (GDPR vs PDPL), policy-hierarchy generation and the ISO 42001 AI-model register governing the Red/Blue AI. |
| **Raneen Mohamed** (risk lead) | 320230121 | Pluggable ISRM risk engine, budget-capped treatment optimizer, BIA validation (RTO+WRT≤MTD, RPO), automated AAR and breach-notification clock, the operations dashboard. |
| Khaled Hassan Ezz | 320230103 | GRC API endpoints and the shared event store; asset-profile publication; integration contract tests. |
| Habiba Mahmoud Shehata | 320230107 | Blue incident ingestion into live risk recalculation; submission owner. |
| Zeyad Mahmoud Elhadad | 320230091 | Red finding ingestion into likelihood updates; review of the mapping engine's evidence rationale. |

`[TEAM: adjust the per-member wording to match your actual task-board split before submitting.]`

## Appendix — Requirement traceability
See `docs/requirements-traceability.md` (IDs G-*).
