# Software Requirements Specification (SRS)
## Cyber Pulse — Integrated AI-Driven Red–Blue–GRC Cybersecurity Platform

**Course:** CNC 418 / 411 / 419 · Section 2 · E-JUST · **Instructor:** Dr. Muhammad Hataba
**Team:** Zeyad Mahmoud Elhadad (320230091) · Khaled Hassan Ezz (320230103) · Habiba Mahmoud
Shehata (320230107, leader) · Raneen Mohamed (320230121) · Roqaia Ashraf Shehab (320230125)
**Version:** 1.3 (final) · **Date:** 2026-12-26

**Name.** The team and project are called Cyber Pulse. The signed contract and the proposal use the earlier
working name, TRIAD, and some internal code names (`triad_red`, `triad_blue`, `triad_grc`) still do.

**Numbering.** The course refers to SRS items M01–M12 and E01–E08. The codes in sections 3 and 4 are the
team's own mapping of the three project specifications and the bonus challenge. Each item is traced to
the requirement matrix in `docs/requirements-traceability.md`.

---

## 1. Introduction

### 1.1 Purpose
Cyber Pulse is one platform composed of three independently assessable subsystems — an AI Red Team agent
(CNC 418), a vendor-agnostic AI Blue Team pipeline (CNC 411), and a standard-neutral AI GRC &
resilience platform (CNC 419) — plus an integration layer that lets them operate as one enterprise
capability (the bonus challenge).

### 1.2 Scope
All subsystems, targets and lab hosts run reproducibly via `docker-compose`. Offensive activity and
automated containment are confined to an isolated Docker network; only synthetic data is used.

### 1.3 Definitions
`exercise_run_id` (one Purple run) · MTTD/MTTC/MTTR (mean time to detect/contain/recover) ·
RTO/WRT/MTD (recovery time / work recovery time / maximum tolerable downtime) · RPO (recovery point
objective) · assurance ∈ {ai_generated, verified, human_approved}.

### 1.4 References
Capstone handout; `docs/requirements-traceability.md`; `integration/CONTRACTS.md`;
`integration/openapi/cyber-pulse-openapi.yaml`; `integration/schemas/*.schema.json`.

## 2. Overall Description

### 2.1 Architecture
GRC publishes asset criticality; Red exercises targets and reports verified findings; Blue detects,
explains and contains, reporting incidents; GRC updates risk and resilience. A shared event store
guarantees idempotency, validation, ordering and provenance. See `docs/architecture.md`.

### 2.2 Operating environment
Python 3.12 services in Docker; an isolated `internal` target network; a pluggable LLM provider
(Groq `openai/gpt-oss-120b` by default — confirmed live — or a local Ollama model); optional self-hosted **n8n** for glue (webhooks, approvals, alerts) only.

### 2.3 Constraints
Hard-coded target allowlist; synthetic data only; no real personal data to external LLM APIs;
high-impact containment requires human sign-off; schemas are frozen at v1.

## 3. Mandatory Functional Requirements (M01–M12, team mapping)

| SRS | Requirement | Subsystem | Matrix IDs | Evidence (code · test) |
|---|---|---|---|---|
| **M01** | Publish machine-readable asset criticality profiles (asset_id, criticality_tier, MTD, RPO, applicable_standards) | GRC | G-INT-01 | `grc/app/main.py` `GET /api/v1/assets/profile` · `grc/tests/test_api.py` |
| **M02** | Autonomous, GRC-prioritised multi-step attack-chain planning and execution (six live chains: web, API, workflow-bypass, LLM injection, insecure-LLM-output, mobile API; the Groq planner orders them) | Red | R-ARC-01/02, R-CHN-01/02 | `red/app/triad_red/{live,api,workflow,llm,insecure_output,mobile}_chain.py`, `planner.py` · `test_*_chain.py` |
| **M03** | Deterministic proof-of-exploitation before logging (anti-hallucination) | Red | R-VER-01..05 | `red/app/triad_red/oracles.py` · `test_oracles.py` |
| **M04** | Standardised findings export: JSON **and SARIF 2.1.0**, chains preserved | Red | R-INT-03/04 | `red/app/triad_red/sarif.py` · `test_findings_sarif.py` |
| **M05** | Hard-coded target allowlist / sandbox enforcement | Red | R-SAFE-01/02 | `red/app/triad_red/allowlist.py` · `test_allowlist.py` |
| **M06** | Vendor/OS-agnostic telemetry normalisation into a unified schema | Blue | B-TEL-01..06 | `blue/app/triad_blue/{schema,parsers}.py` · `test_parsers.py` |
| **M07** | Hybrid detection (rules + ML/SHAP) with an evidence-backed explanation on every alert (XAI), plus Groq/offline alert triage mapping to ATT&CK | Blue | B-DET-01/02, B-XAI-01/02, B-ARC-05 | `blue/app/triad_blue/{detect,ml,triage}.py` · `test_{detect,ml,triage}.py` |
| **M08** | Confusion-matrix evaluation (P/R/F1/Accuracy) on a labeled dataset | Blue | B-EVAL-01/02/03 | `blue/app/triad_blue/{evaluate,dataset}.py` · `test_evaluate.py` |
| **M09** | Vendor-neutral SOAR containment with human-in-the-loop guardrails + audit | Blue | B-SOAR-01, B-ARC-07/08 | `blue/app/triad_blue/soar.py` · `test_soar.py` |
| **M10** | Standard-neutral RAG ingestion (incl. an unseen-document upload endpoint) + cross-framework control mapping with rationale | GRC | G-ING-01/02, G-MAP-01..08 | `grc/app/triad_grc/{rag,mapping}.py`, `POST /api/v1/compliance/ingest-document` · `test_rag_mapping.py`, `test_compliance_and_acceptance.py` |
| **M11** | Pluggable ISRM risk engine + budget-constrained treatment optimizer + BIA (RTO+WRT≤MTD, RPO) + risk-acceptance sign-off (named CISO, audit) and a CSIRT escalation matrix | GRC | G-RSK-01, G-TRT-02, G-BIA-01/02/05 | `grc/app/triad_grc/{risk,optimizer,bia,csirt}.py`, `/api/v1/risk/acceptance`, `/api/v1/csirt/escalation` · `test_{risk,optimizer,bia,csirt,compliance_and_acceptance}.py` |
| **M12** | Cross-course integration: shared ids, idempotent validated event store, traceability | Integration | I-DATA-01/02/03, I-FLOW-01 | `integration/triad_integration/{event_store,purple_loop}.py` · `test_purple_loop.py` |

## 4. Extended / Bonus Requirements (E01–E08, team mapping)

| SRS | Requirement | Matrix IDs | Evidence |
|---|---|---|---|
| **E01** | Attack chain spanning ≥2 domains against an unseen target | R-CHN-01/03 | Partly done: `demo_chain.py`, live chains; `test_heldout_variant.py` shows the steps that do not yet adapt |
| **E02** | WAF/rate-limit detection and payload adaptation | R-CHN-04 | Not built (stretch); no WAF target in the lab |
| **E03** | Concept-drift: modified variants flagged low-confidence / fail safe | B-EVAL-04 | `blue/app/triad_blue/drift.py` · `test_drift.py` |
| **E04** | Closed-loop evasion round (Red evades, Blue fails safe, GRC updates) | I-ADV-01 | `integration/triad_integration/closed_loop.py` · `test_closed_loop.py` |
| **E05** | Conflicting-obligations detection (GDPR erasure vs PDPL retention) | G-MAP-09 | `mapping.py` · `test_rag_mapping.py` |
| **E06** | Resilience: duplicates, malformed, out-of-order, partial availability | I-DATA-02, I-FAIL-01 | `event_store.py` · `test_failure_injection.py` |
| **E07** | Automated AAR with GDPR/PDPL 72-hour breach-notification clock | G-BIA-05/06 | `aar.py` · `test_aar_threat.py` |
| **E08** | n8n glue orchestration (webhooks, approvals, alerts) | I-FLOW-01 | `integration/n8n/*.json` |

## 5. Non-Functional Requirements

- **Reproducibility:** `docker compose up` on a clean machine; CI builds and health-checks all services.
- **Security/safety:** isolated network; allowlist; synthetic data; human sign-off for high-impact actions.
- **Auditability:** every cross-service record carries `assurance` and `provenance`.
- **Testability:** 181 automated tests across the four subsystems (red, blue, grc, integration).
- **Explainability:** no AI decision is accepted on a bare confidence score.

## 6. Data & Interface Requirements
Frozen v1 schemas (`integration/schemas/`), the OpenAPI 3.0 contract
(`integration/openapi/cyber-pulse-openapi.yaml`), and the identifier/timestamp/lifecycle conventions in
`integration/CONTRACTS.md`.

## 7. Traceability
Every M/E item above cites the repository requirement IDs and the code and test that satisfy it. The
full matrix (`docs/requirements-traceability.md`) traces every handout "must" to an owner and evidence.
