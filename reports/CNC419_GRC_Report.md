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

The three capabilities the proposal singles out are all demonstrated end-to-end. **Unseen
regulation:** an uploaded document the platform has never seen is split into requirement units,
concept-tagged and made retrievable immediately, then mapped against the pre-loaded frameworks.
**Conflict handling:** where two obligations cannot both be satisfied, the platform surfaces the
tension for a human decision instead of silently resolving it. **Risk dynamics:** the register is
never static — it recomputes from the live stream of verified Red findings and Blue containments, so
leadership sees today's posture, not last quarter's spreadsheet.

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
  depend on). Worked example: the NileCart payment service is classified for Spoofing (stolen
  session), Tampering (price/quantity manipulation) and Information Disclosure (BOLA on orders); the
  dependency graph then flags the single Postgres instance as a SPOF because the web, payment and
  admin services all depend on it, so its loss exceeds several assets' MTD at once.
- **Dynamic inherent & residual risk.** A **verified** Red finding raises likelihood (more for a
  multi-step chain); a Blue containment/patch lowers residual risk. Scores are recomputed, never
  hand-edited, and every change records a human-readable driver.

`[SCREENSHOT: the risk register updating live as a finding then a containment arrive]`

Worked example on a tier-1 asset: inherent risk starts at likelihood 2 × impact 5 = 10 (High). A
verified multi-step Red finding raises likelihood to 4 (the chain length increases the uplift),
moving the score to 20 (Critical). A recorded Blue containment with 0.5 effectiveness lowers the
residual to roughly 10, and the register records the driver for each change — no score is edited by
hand.

### 5.1 AI governance register (ISO 42001, Pillar I)

`governance.default_ai_model_register` governs the platform's **own** AI components, not only the
enterprise's. Each entry records purpose, data classification, the autonomy boundary, the human-
oversight mechanism, an ISO 42001 risk tier and the model's residual risks:

| Model | Purpose | Autonomy boundary | Oversight | Tier |
|---|---|---|---|---|
| Red planner | Plan attack vectors | May not declare an exploit succeeded without a deterministic oracle; allow-listed targets only | Human reviews findings | high |
| Blue ML | Anomaly / classification | May not auto-contain a tier-1/2 asset without approval | HITL gate; explanation per alert | high |
| GRC mapping | Cross-framework retrieval | May not commit a mapping as authoritative without review | Analyst confirms; evidence cited | limited |

## 6. Pillar III — Budget-constrained treatment optimizer

`optimizer.py` supports all four strategies (Mitigate, Transfer, Avoid, Accept) and solves an exact
0/1 knapsack to pick the highest total risk reduction within a hard budget. Risks it cannot afford to
treat are surfaced as **Accept**, which requires a named Risk Owner / CISO sign-off.

`[SCREENSHOT: optimiser output — chosen safeguards, total cost vs budget, accepted risks]`

Worked example: given five candidate safeguards with costs and expected risk reductions and a fixed
budget, the 0/1 knapsack selects the subset maximising total reduction. Safeguards left unfunded are
returned as **Accept** decisions, each requiring a named risk owner's sign-off, so nothing is
silently dropped.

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

Every inbound event is written to a shared **event store** that is validated, ordered and carries
provenance (which subsystem produced it, under which `exercise_run_id`), so the full GRC → Red → Blue
→ GRC loop is auditable after the fact and replayable in the defense. Idempotency on `event_id` means
a retried webhook never double-counts a finding, and a malformed payload is rejected at the boundary
rather than corrupting the register. The same `exercise_run_id` threads a Red finding, the Blue alert
it raised and the GRC risk change, which is what lets the dashboard tell one coherent story.

`[SCREENSHOT: the API serving a profile and accepting/deduplicating a finding]`

### 8.1 Operations dashboard & KPI export

`GET /dashboard` renders a live board from the read endpoints (`/risk/register`, `/mappings`,
`/conflicts`, `/spofs`): the current risk posture per asset, the open framework conflicts, the single
points of failure, and the incident KPIs (MTTD/MTTC/MTTR) exported from Blue. Because it is built
from the same recomputed state, it updates as findings and containments arrive rather than showing a
hand-maintained snapshot — the "dynamic risk" the rubric asks leadership to be able to see at a glance.
`[SCREENSHOT: the /dashboard view with a Critical risk and an open conflict.]`

## 9. Guardrails (Section 5)

All asset registers, financials, SLAs and incident records are synthetic; AI-generated mappings,
risk assessments and reviews are traceable to evidence and flagged for human review where the
decision carries material impact (the `assurance` field: ai_generated / verified / human_approved).

## 10. Evaluation & Testing

27 GRC unit tests cover the risk maths (both methodologies, finding/containment updates), the BIA
inequality in both directions, the knapsack's optimality and sign-off surfacing, the AAR, SPOF
detection, cross-framework retrieval and mapping, the GDPR/PDPL conflict, gap detection, and ingesting
an unseen document. `[SCREENSHOT: pytest run.]`

### 10.1 Limitations & threats to validity

- The control catalogue uses public standards and paraphrased excerpts of licensed ones (ISO/PCI), so
  the mappings demonstrate the method on representative text, not the full certified clause wording.
- Relationship classification uses concept tags curated for this catalogue; an unseen framework with
  unfamiliar vocabulary may map with lower confidence and is surfaced for analyst review rather than
  auto-accepted.
- All asset registers, financials, SLAs and incidents are synthetic; the risk scores are illustrative
  of the method, not a real NileCart risk posture.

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
