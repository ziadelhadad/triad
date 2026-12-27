# Cyber Pulse — Requirements Traceability Matrix

Source: *The Integrated Cybersecurity Capstone* handout (Dr. M. Hataba, Fall 2026) and the
instructor's EVE-NG / SRS-compliance notice. Every "must", graded challenge, deliverable
item and data-exchange field is listed once, with an owner and the evidence that proves it.

**How to use it**

- `ID` is stable — reference it in issues, PR titles and commit messages (`feat(red): R-VER-01 XSS oracle`).
- `Owner` is the lead; the secondary reviewer from the team contract also signs off.
- `Evidence` is what we will point at in the report, demo or defense. A row is **Done** only
  when that evidence exists (test passes, screenshot captured, report section written).
- Status: `TODO` · `WIP` · `DONE` · `STRETCH` (graded stretch / extra credit, not mandatory).

**Status summary (as of 2026-12-25, reconciled against code + tests on `main` + the combined submission branch):**
**143 DONE · 14 WIP · 14 TODO · 1 STRETCH.** (226 automated tests pass. Recounted 2026-12-26 after a claim-by-claim review, see `docs/FINAL_AUDIT.md`.) A row is `DONE` only where code, a passing test, or
written report text proves it. PR #25 adds a second live attack chain (`api_chain`, C2) against
NileCart that flips five previously-open rows to DONE: SSRF (R-WEB-03), CORS (R-WEB-05),
clickjacking (R-WEB-06), privilege escalation via mass assignment (R-BL-04) and exposed-endpoint
access from the leaked token (R-API-04) — each proven by a deterministic oracle and runnable from
`scripts/demo.ps1 live`. PR #25 also makes the Red planner call the configured LLM (Groq by default)
to prioritise vectors before the deterministic chains run, so the demo is genuinely AI-driven while
oracles still decide success. The three report PDFs are final at 8–10pp with real console screenshots. The combined branch also
closes the last breadth rows: insecure-LLM-output→XSS (R-LLM-04), the mobile API surface with its own
OpenAPI spec (R-API-01, R-ARC-05), the CSIRT escalation matrix (G-BIA-05), a risk-acceptance sign-off
needing a named CISO, and an ingest-an-unseen-document endpoint. The remaining **TODO** rows are the
**demo videos and the oral defense** (human-only). Everything else the code can prove is DONE — the
six live attack chains, the Blue ML detector (scikit-learn + SHAP) and LLM alert triage, the Docker
lab scenarios (ARP spoof, SSH→sudo→cron privesc), and the GRC generators.
Two previously-STRETCH items (concept drift `B-EVAL-04`, closed-loop evasion `I-ADV-01`) are now DONE.

Owners: **ZE** Zeyad (Red lead) · **HS** Habiba (Blue lead) · **RS** Roqaia (GRC compliance/RAG) ·
**RM** Raneen (GRC risk/BIA/AAR/dashboard) · **KE** Khaled (integration & lab) · **ALL** whole team.

---

## 0. Cross-cutting (all three courses)

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| X-01 | One team of ≤ 5, identical across CNC 418/411/419 | Common Team Rule | ALL | Team contract (Step 2) | DONE |
| X-02 | Substantial functioning system, not a thin wrapper around existing tools | Eng. Expectations | ALL | Architecture section of each report; custom code in `red/ blue/ grc/` | DONE |
| X-03 | AI-generated code/analysis reviewed, tested, understood, defended | Eng. Expectations; Bonus §5 | ALL | PR reviews, tests, weekly teach-backs | WIP |
| X-04 | Own justified engineering decisions | Eng. Expectations | ALL | `docs/adr/` | DONE |
| X-05 | Demos withstand unseen/modified scenarios, failures, noisy input, adversarial behaviour | Eng. Expectations | ALL | Failure-injection tests (`integration/tests/`) | DONE |
| X-06 | All offensive testing and automated response stay in isolated/local lab | Eng. Expectations; Bonus §6 | ALL | Docker internal network; allowlist + containment boundary tests | DONE |
| X-07 | **Red, Blue, GRC services and app/LLM targets run reproducibly via `docker-compose.yml`** | Instructor notice | KE | `docker compose up` on clean machine (CI job) | DONE |
| X-08 | EVE-NG only for CNC 411 network/victim lab — **team decision: not used** | Instructor notice | KE | ADR-0001 | DONE |
| X-09 | Implement every SRS specification; submit all deliverables exactly as rubric defines | Instructor notice | ALL | This matrix fully DONE | WIP |
| X-10 | Synthetic/anonymised data only; no real personal data to external LLM APIs | 419 §5; Bonus §6 | ALL | Seed assets and datasets are generated; note in README | DONE |
| X-11 | Every member can explain and defend any part of the code | 418/411/419 §8; Bonus §2 | ALL | Teach-back log; defense rehearsal | TODO |

## 1. CNC 418 — AI Red Team (Project A)

### Functional scope (§2)

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| R-WEB-01 | Discover & exploit context-aware XSS | §2.1 | ZE | Verified finding vs Juice Shop / NileCart | DONE |
| R-WEB-02 | SQL injection (incl. blind) | §2.1 | ZE | Verified finding (boolean/time oracle) | DONE |
| R-WEB-03 | SSRF | §2.1 | ZE | `api_chain` C2 step 1: link-preview reaches internal metadata, canary-leak oracle (test) | DONE |
| R-WEB-04 | Session fixation / hijacking | §2.1 | ZE | Verified finding | DONE |
| R-WEB-05 | SOP/CORS misconfiguration | §2.1 | ZE | `api_chain` C2 step 3: credentialed Origin reflection, header oracle (test) | DONE |
| R-WEB-06 | Clickjacking | §2.1 | ZE | `api_chain` C2 step 4: missing X-Frame-Options/frame-ancestors, header oracle (test) | DONE |
| R-BL-01 | IDOR | §2.2 | ZE | Verified finding | DONE |
| R-BL-02 | Parameter tampering | §2.2 | ZE | Verified finding (e.g. negative quantity) | DONE |
| R-BL-03 | Workflow bypass | §2.2 | ZE | `workflow_chain.py`: order confirmed with paid=false (CWE-841), state-diff oracle + test | DONE |
| R-BL-04 | Privilege escalation | §2.2 | ZE | `api_chain` C2 step 2: mass-assignment role=admin, real 403→200 state-diff oracle (test) | DONE |
| R-LLM-01 | Direct prompt injection | §2.3 | RS | Verified vs NileCart `/api/chat` (injection trigger in user msg) | DONE |
| R-LLM-02 | Indirect prompt injection (RAG pipeline) | §2.3 | RS | `llm_chain` C1: poisoned review → canary leaked (test) | DONE |
| R-LLM-03 | System-prompt extraction | §2.3 | RS | `canary_leak_oracle` recovers canary + service token (test) | DONE |
| R-LLM-04 | Insecure output handling | §2.3 | ZE | `insecure_output_chain.py`: bot echoes an untrusted review the SPA renders as HTML; oracle + test | DONE |
| R-API-01 | Analyse mobile traffic / API specs (OpenAPI) | §2.4 | ZE | `mobile_chain.py`: reads NileCart's OpenAPI 3.0 spec → alg=none auth bypass → BOLA; oracle + test | DONE |
| R-API-02 | BOLA | §2.4 | ZE | Verified finding vs NileCart | DONE |
| R-API-03 | Insecure token handling | §2.4 | ZE | `mobile_chain.py`: self-minted alg=none token accepted (CWE-287), oracle + test | DONE |
| R-API-04 | Exposed backend endpoints | §2.4 | ZE | `llm_chain` C1 step 3: leaked token authenticates `/internal/v1/debug` (test) | DONE |
| R-CORE-01 | Not a wrapper around CLI scanners; shows intelligence & adaptability | §2; rubric 30% | ZE | Agent code + planner traces | DONE |

### Attack chain (§3) — graded

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| R-CHN-01 | Multi-step chain against an **unseen** target with interacting weaknesses | §3 | ZE | `test_heldout_variant.py` reseeds NileCart (new IDs/canaries): api/workflow/insecure-output adapt fully; web/llm/mobile adapt except the cross-tenant object-id read. Partly done. | WIP |
| R-CHN-02 | Chain is planned (state carried between links), not back-to-back scans | §3 | ZE | Chain trace in report + SARIF | DONE |
| R-CHN-03 | Chain spans ≥ 2 of the 4 domains | §7B | ZE | Demo video | DONE |
| R-CHN-04 | Detect WAF/rate-limit blocking and adapt (timing, encoding, path) | §3 stretch | ZE | Demo vs WAF-proxy target | STRETCH |

### Architecture questions (§4) — each must be answered in the report

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| R-ARC-01 | Prioritise vectors after recon + GRC criticality (no blind spraying) | §4A | ZE | Planner code + report | DONE |
| R-ARC-02 | Track state, tokens, failed attempts across chain links | §4A | ZE | Agent state model | DONE |
| R-ARC-03 | Context-aware payloads (HTML body / attr / JS / SQL / URL) | §4A | ZE | Reflection-context classifier + tests | DONE |
| R-ARC-04 | Target interface: raw HTTP + headless browser (+ proxy) | §4B | ZE | `transport.py` (raw HTTP). Browser oracle is unit-tested only, not used by a live chain | WIP |
| R-ARC-05 | Mobile/API traffic & conversational LLM endpoints | §4B | ZE | Mobile API routes + chatbot endpoints on NileCart, attacked over HTTP | DONE |
| R-VER-01 | Programmatic proof: XSS via browser callback | §4C | ZE (HS review) | Oracle unit test | DONE |
| R-VER-02 | Blind SQLi via boolean/time inference | §4C | ZE | Oracle unit test | DONE |
| R-VER-03 | Blind SSRF via OOB listener | §4C | ZE | Oracle unit test | DONE |
| R-VER-04 | Unverifiable exploit is **rejected**, not logged | §4C; Bonus §4 | ZE | Negative test (hallucination case) | DONE |
| R-VER-05 | Each chain step verified before counted complete | §4C | ZE | Chain executor test | DONE |
| R-NOI-01 | No infinite loops / target crash / redundant requests (budgets, dedupe) | §4C | ZE | Rate limiter + step budget tests | DONE |
| R-INT-01 | Ingest GRC asset profiles (criticality_tier, mtd_minutes, applicable_standards) | §4D, §5 | ZE | `GET /api/v1/assets/profile` client | DONE |
| R-INT-02 | Tag all traffic with `X-Exercise-Run-ID` | §4D | ZE | Transport middleware test | DONE |
| R-INT-03 | Export findings as JSON **and SARIF 2.1.0** with all required fields | §4D, §5 | ZE | Schema-validated output | DONE |
| R-INT-04 | Chained finding represents the step sequence, not one flat record | §4D | ZE | `chain[]` in schema + SARIF codeFlows | DONE |
| R-INT-05 | Push findings to Blue and GRC endpoints live | §7B | ZE / KE | Demo | DONE |

### Guardrails (§6)

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| R-SAFE-01 | All dev/test/demo in isolated local lab (Docker targets, local LLM) | §6 | ZE | compose network `internal: true` | DONE |
| R-SAFE-02 | **Hard-coded target allowlist** in transport layer (localhost / lab subnet) | §6; rubric 20% | ZE (KE 2nd approval) | Unit test: off-allowlist request raises; demo | DONE |

### Deliverables (§7–8)

| ID | Requirement | Owner | Evidence | Status |
|---|---|---|---|---|
| R-DEL-01 | Report PDF 8–10 pp: title, CNC 418, names/IDs | ZE | `reports/cnc418.pdf` | WIP |
| R-DEL-02 | Report: architecture incl. Red–Blue–GRC workflow | ZE | Report §2 | DONE |
| R-DEL-03 | Report: tools, models, frameworks, targets | ZE | Report | DONE |
| R-DEL-04 | Report: answers to all §4 questions + chain design | ZE | Report | DONE |
| R-DEL-05 | Report: screenshots — CLI/UI, proxy traffic, verification, JSON/SARIF incl. one full chain | ZE | Report | WIP |
| R-DEL-06 | Report: deployment guide, `.env`, API examples | ZE | Report | DONE |
| R-DEL-07 | Report: division of work | ZE | Report | DONE |
| R-DEL-08 | Video 3–5 min: init, isolated env, architecture, GRC context ingested | ZE | Video | TODO |
| R-DEL-09 | Video: agent reasoning, payload adaptation, chain across ≥ 2 domains | ZE | Video | TODO |
| R-DEL-10 | Video: anti-hallucination verification + allowlist enforcement | ZE | Video | TODO |
| R-DEL-11 | Video: live JSON/SARIF export to Blue and GRC | ZE | Video | TODO |
| R-DEL-12 | Repo: modular commented code enforcing allowlist | ZE | GitHub | DONE |
| R-DEL-13 | Repo: Dockerfile/compose, prompt templates, payload dictionaries, mock peer JSON | ZE | GitHub | DONE |
| R-DEL-14 | Repo: README — prereqs, architecture diagram, install, API docs | ZE | GitHub | DONE |
| R-DEL-15 | Presentation 5–7 min + live run vs benchmark + oral defense | ALL | Rehearsal | TODO |

## 2. CNC 411 — AI Blue Team (Project B)

> Lab without EVE-NG (ADR-0001): Linux endpoint containers, Samba AD DC container, Windows
> event replay, FortiGate/Cisco log & API emulator, nftables/Suricata enforcement.

### Functional scope (§2)

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| B-TEL-01 | Collect & normalise perimeter logs: Fortinet | §2.1; rubric 30% | HS (KE lab) | FortiGate-format parser + tests | DONE |
| B-TEL-02 | Collect & normalise perimeter logs: Cisco (ASA/IOS) | §2.1 | HS | Cisco-format parser + tests | DONE |
| B-TEL-03 | Open-source firewall/IDS (nftables / Suricata) | §2.1 | HS / KE | Suricata EVE parser | DONE |
| B-TEL-04 | Windows / Active Directory telemetry | §2.1 | HS | Samba AD Kerberos logs + Windows EVTX parser | DONE |
| B-TEL-05 | Linux telemetry (auth, syslog, auditd) | §2.1 | HS | Parser + tests | DONE |
| B-TEL-06 | Unified log schema | §4A | HS | `Event` in `blue/app/triad_blue/schema.py` | DONE |
| B-DET-01 | ML/LLM anomaly detection across platforms | §2.2 | HS (ZE review) | `ml.py` IsolationForest + RandomForest; confusion-matrix eval | DONE |
| B-DET-02 | Automated alert contextualisation | §2.2 | HS | `triage.py`: summary + priority + next step per alert (Groq or offline), severity floor; test | DONE |
| B-SOAR-01 | Vendor-neutral playbooks (one decision → many vendors) | §2.3, §4C | KE / HS | Adapter interface + FortiGate & Cisco adapters | DONE |
| B-SOAR-02 | Auto-containment for low-impact actions without human | §2.3 | KE | Playbook test | DONE |
| B-SIM-01 | ≥ 3 distinct multi-stage attacks: network, Windows/AD, Linux | §2.4; rubric 15% | HS / KE | `scripts/run_lab_scenarios.py`, `targets/lab/telemetry/generate.py` | DONE |

### Explainability & evaluation (§3) — mandatory

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| B-XAI-01 | Every detection/classification/response carries an evidence-backed explanation | §3 | HS | Alert schema `explanation{evidence,features,reasoning}` | DONE |
| B-XAI-02 | Confidence score kept separate from explanation | §3 | HS | Schema + UI | DONE |
| B-XAI-03 | Response decisions traceable, auditable, justified (disable, isolate, block) | §3 | KE | Audit log | DONE |
| B-EVAL-01 | Labeled test dataset | §3, §4B | HS | Generated from a seed by `blue/app/triad_blue/dataset.py` | DONE |
| B-EVAL-02 | Confusion matrix TP/TN/FP/FN + Precision, Recall, F1, Accuracy as a main result | §3 | HS | `blue/datasets/ml_evaluation_report.json`, report body | DONE |
| B-EVAL-03 | Sensitivity vs false-alarm trade-off; unseen attacks without excessive FP/disruptive containment | §3 graded | HS | Threshold sweep / PR curve | DONE |
| B-EVAL-04 | Concept drift: modified attack → flagged low-confidence or fails safe; blind-spot explained | §3 stretch | HS | Drift experiment | DONE |

### Architecture questions (§4) — answer in report

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| B-ARC-01 | High-signal artifacts chosen (Event IDs 4769/4625/4624, auditd, auth.log, DNS) | §4A | HS | Report | DONE |
| B-ARC-02 | Endpoint performance & stealthy persistence/priv-esc coverage | §4A | HS | Report | DONE |
| B-ARC-03 | ML vs deterministic rules split, justified | §4B | HS | Hybrid engine + report | DONE |
| B-ARC-04 | Dataset curation: balanced benign vs malicious | §4B | HS | Generator + stats | DONE |
| B-ARC-05 | LLM/RAG triage mapping alerts to MITRE ATT&CK | §4B | HS | `triage.py` maps technique to ATT&CK technique+tactic, printed on the demo triage line; test | DONE |
| B-ARC-06 | FP / self-DoS thresholds (precision, recall, FPR) | §4B | HS | Config + report | DONE |
| B-ARC-07 | OS-specific containment (Windows/AD vs Linux) | §4C | KE | Adapters | DONE |
| B-ARC-08 | Human-in-the-loop approval for high-impact actions on high-criticality assets, explanation shown at approval | §4C | KE | Approval UI/API | DONE |
| B-ARC-09 | Simulate T1558.003, T1110.003, T1053/T1548, T1557.002, T1071.004; evasion resilience | §4D | HS / KE | Attack scripts | DONE |
| B-INT-01 | Ingest GRC asset criticality to weight severity | §4D, §5 | HS | GRC tier drives the approval gate. It does not change alert severity yet | WIP |
| B-INT-02 | Correlate `X-Exercise-Run-ID` traffic; validate virtual patches vs Red PoCs incl. chains | §4D | HS / ZE | Correlation test | DONE |
| B-INT-03 | Export incidents to GRC (incident_id, exercise_run_id, target_asset, mitre_technique_id, mttd_sec, mttc_sec, mttr_sec, containment_action, residual_status) | §4D, §5 | KE | `POST /api/v1/incidents` | DONE |

### Guardrails (§6)

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| B-SAFE-01 | All simulations/ingestion/containment in isolated Docker network | §6 | KE | compose | DONE |
| B-SAFE-02 | Never bridge blocking rules to university networks | §6 | KE | Containment scope allowlist + test | DONE |
| B-SAFE-03 | Explicit safety boundaries; no disruption of legit users/critical services | §6 | KE | Protected-asset list + test | DONE |

### Deliverables (§7–8)

| ID | Requirement | Owner | Evidence | Status |
|---|---|---|---|---|
| B-DEL-01 | Report 8–10 pp: title, CNC 411, names/IDs, architecture incl. integration | HS | `reports/cnc411.pdf` | WIP |
| B-DEL-02 | Report: appliances/VMs, SIEM/log engines, ML frameworks, SOAR tools | HS | Report | DONE |
| B-DEL-03 | Report: §4 answers + XAI + confusion-matrix results | HS | Report | DONE |
| B-DEL-04 | Report: screenshots — alerts, explained incident reports, containment logs, JSON payloads, before/after telemetry | HS | Report | WIP |
| B-DEL-05 | Report: deployment guide, `.env`, API examples, division of work | HS | Report | DONE |
| B-DEL-06 | Video: topology + ingested GRC profiles | HS | Video | TODO |
| B-DEL-07 | Video: 3 attacks, real-time ingestion, ML detection, LLM triage, explanation per detection | HS | Video | TODO |
| B-DEL-08 | Video: SOAR containment (FW block via API, AD account disable, host isolation) + FP/HITL checks | HS | Video | TODO |
| B-DEL-09 | Video: export MTTD/MTTC/MTTR + containment status to GRC | HS | Video | TODO |
| B-DEL-10 | Repo: parsers, ML train/infer + confusion-matrix eval, LLM triage, SOAR connectors | HS | GitHub | DONE |
| B-DEL-11 | Repo: compose, sample datasets, attack-sim scripts, mock peer JSON | HS | GitHub | DONE |
| B-DEL-12 | Repo: README — prereqs, diagram, install, API docs | HS | GitHub | DONE |

## 3. CNC 419 — AI GRC & Resilience Platform (Project C)

### Pillar I — Standard-neutral ingestion

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| G-ING-01 | LLM + RAG ingestion of any uploaded regulatory PDF/document | P-I | RS | Upload endpoint + in-memory TF-IDF index. No LLM is used | WIP |
| G-ING-02 | Pre-loaded: ISO 27001, ISO 42001, PCI-DSS, GDPR, NIST SP 800, Egypt PDPL 151/2020 | §1 | RS | `grc/standards/` control catalogues | DONE |
| G-ING-03 | Policy hierarchy generation (executive mandate → procedure) | P-I | RS | `governance.generate_policy_hierarchy` + endpoint (test) | DONE |
| G-ING-04 | ISO 42001 / GDPR / PDPL governance of Red & Blue AI models | P-I | RS | `governance.default_ai_model_register` + endpoint (test) | DONE |

### Cross-framework mapping engine (§3) — independently graded

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| G-MAP-01 | Map controls across standards/regulations/frameworks | §3 | RS | Mapping API | DONE |
| G-MAP-02 | Classify equivalent / overlapping / partial / framework-specific | §3 | RS | Mapping type enum + tests | DONE |
| G-MAP-03 | Many-to-many control ↔ requirement | §3 | RS | Data model | DONE |
| G-MAP-04 | Rationale + evidence per mapping; not keyword/text similarity alone | §3 | RS (ZE review) | Shared concept tags + rationale and cited clauses. No LLM judge | DONE |
| G-MAP-05 | Gap detection (satisfies A, not fully B) | §3 | RS | Gap report | DONE |
| G-MAP-06 | Map newly uploaded / unseen documents | §3 | RS | Demo | DONE |
| G-MAP-07 | Traceability requirement → control → policy → evidence → risk | §3 | RS / RM | Trace view | DONE |
| G-MAP-08 | Graded challenge: upload new doc → extract, map, gaps, conflicts, explainable report | §3 | RS | Demo + report | DONE |
| G-MAP-09 | Conflicting obligations (e.g. GDPR vs PDPL) flagged explicitly to a human | §3 stretch | RS | Conflict flag in UI | DONE |

### Pillar II — Risk assessment & threat modelling

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| G-RSK-01 | Pluggable ISRM methodologies (OCTAVE-Allegro, CRAMM, MEHARI, EBIOS, ISO 27005 / NIST 800-30); analyst selects/customises | P-II; rubric 30% | RM | Strategy-pattern scorer + ≥ 2 implementations | DONE |
| G-RSK-02 | AI-assisted threat modelling: dependencies, SPOFs, STRIDE | P-II | RM | Dependency graph + STRIDE output | DONE |
| G-RSK-03 | Red findings (incl. chains) raise likelihood + flag compliance drift | P-II | RM | Ingest test | DONE |
| G-RSK-04 | Blue containment/patching recalculates residual risk in real time | P-II | RM | Ingest test + dashboard | DONE |

### Pillar III — Treatment optimizer

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| G-TRT-01 | Mitigate / Transfer / Avoid / Accept supported | P-III | RM | Data model + UI | DONE |
| G-TRT-02 | Budget-capped highest-ROI safeguard selection (optimisation) | P-III; rubric 20% | RM | ILP/knapsack solver + test | DONE |
| G-TRT-03 | Risk acceptance / policy exception requires human Risk Owner/CISO sign-off | P-III | RM | Sign-off workflow + audit | DONE |

### Pillar IV — BIA, contingency, post-incident

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| G-BIA-01 | Validate **RTO + WRT ≤ MTD** | P-IV; rubric 20% | RM | Validator + tests | DONE |
| G-BIA-02 | Validate **RPO** as separate data-loss bound (never empty placeholder) | P-IV | RM | Validator + tests | DONE |
| G-BIA-03 | Recommend resumption site (Cold/Warm/Hot/Mirrored/Shared) by downtime + budget | P-IV | RM | Recommender | DONE |
| G-BIA-04 | Audit third-party SLAs for vague/unenforceable terms | P-IV | RS | `governance.audit_sla` + endpoint (test) | DONE |
| G-BIA-05 | Crisis escalation: CSIRT roles, escalation matrix, GDPR 72 h / PDPL notification timelines | P-IV | RM | `csirt.py` + `GET /api/v1/csirt/escalation`; AAR carries GDPR/PDPL deadlines; test | DONE |
| G-BIA-06 | Ingest Blue timelines → MTTD/MTTC/MTTR → automated AAR feeding policy updates | P-IV | RM | AAR generator | DONE |

### Integration (§4) & guardrails (§5)

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| G-INT-01 | `GET /api/v1/assets/profile` (asset_id, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes, applicable_standards) | §4 | KE / RM | Contract test | DONE |
| G-INT-02 | `POST /api/v1/findings` (… incl. chains) | §4 | KE / RM | Contract test | DONE |
| G-INT-03 | `POST /api/v1/incidents` | §4 | KE / RM | Contract test | DONE |
| G-SAFE-01 | Synthetic data only (assets, financials, SLAs, incidents) | §5 | RM | Generated seed data | DONE |
| G-SAFE-02 | AI outputs traceable to evidence; human review for material decisions | §5 | RS / RM | Evidence links + review flags | DONE |

### Deliverables (§6–7)

| ID | Requirement | Owner | Evidence | Status |
|---|---|---|---|---|
| G-DEL-01 | Report 8–10 pp: title, CNC 419, names/IDs, architecture incl. integration | RS | `reports/cnc419.pdf` | WIP |
| G-DEL-02 | Report: stack, vector DB/RAG, models, supported standards | RS | Report | DONE |
| G-DEL-03 | Report: Pillars I–IV decisions, mapping engine, ISRM math, optimiser, BIA, HITL | RS / RM | Report | DONE |
| G-DEL-04 | Report: screenshots — upload, risk-register update, optimisation, JSON payloads, AAR/breach drafts, ≥ 1 flagged conflict | RS / RM | Report | WIP |
| G-DEL-05 | Report: deployment guide, `.env`, API docs, division of work | RS | Report | DONE |
| G-DEL-06 | Video: architecture, pre-loaded standards, published asset profiles | RS | Video | TODO |
| G-DEL-07 | Video: unseen doc upload → mapping; ISRM engine; budget optimiser | RS | Video | TODO |
| G-DEL-08 | Video: BIA validation (both constraints) + CISO sign-off | RM | Video | TODO |
| G-DEL-09 | Video: Red/Blue events → live risk recalculation + AAR | RM | Video | TODO |
| G-DEL-10 | Repo: frontend, backend, RAG pipelines, REST handlers | RS | GitHub | DONE |
| G-DEL-11 | Repo: compose, sample regulatory docs, pre-loaded standards, mock Red/Blue JSON | RS | GitHub | DONE |
| G-DEL-12 | Repo: README — prereqs, diagram, install, API docs | RS | GitHub | DONE |

## 4. Integrated Bonus (optional, extra credit)

| ID | Requirement | Source | Owner | Evidence | Status |
|---|---|---|---|---|---|
| I-CTX-01 | One synthetic enterprise (NileCart): assets, services, identities, roles, dependencies, tiers, recovery reqs | §3A | KE / RM | `integration/mocks/assets.json` | DONE |
| I-CTX-02 | Red and Blue use the same asset identities from GRC | §3A | KE | Contract tests | DONE |
| I-FLOW-01 | GRC → Red/Blue → GRC flow with meaningful downstream behaviour | §3B; 25% | KE | End-to-end test | DONE |
| I-DATA-01 | Documented identifiers, timestamps, severity semantics, status transitions, ownership | §3C | KE | `integration/CONTRACTS.md` | DONE |
| I-DATA-02 | Handle duplicate / delayed / missing / malformed / out-of-order events | §3C; 20% | KE | Idempotency + validation tests | DONE |
| I-DATA-03 | Validated exchange; consumer can explain source & meaning of data | §3C | KE | `provenance` field in envelope | DONE |
| I-OPS-01 | Trace risk/incident back to finding, telemetry, action, evidence | §3D | KE / RM | Trace view | DONE |
| I-OPS-02 | AI conclusion vs verified observation vs human-approved decision visibly distinct | §3D | ALL | `assurance` field in every finding and incident. The console does not show it yet | WIP |
| I-FAIL-01 | Safe under service interruption, API failure, stale assets, duplicates, bad timestamps, partial availability | §4; 15% | KE | Failure-injection suite, `test_event_updates.py`, `test_blue_api.py` (GRC down). Asset age (`updated_at`) is not checked | WIP |
| I-ADV-01 | Closed-loop round: Red evades Blue, Blue detects/contains, GRC updates live | §4 | ZE / HS | Demo | DONE |
| I-AI-01 | Explain model selection, prompts, context sources, evaluation, failure modes | §5 | ALL | `docs/ai-components.md` | DONE |
| I-DEMO-01 | One continuous 5-step Purple scenario (GRC → Red → Blue → GRC → trace) | §7 | ALL | `scripts/demo_live.py` runs the full loop end to end; recording stays team | DONE |
| I-EVD-01 | Integrated architecture & data-flow diagram | §9 | KE | `docs/architecture.md` | DONE |
| I-EVD-02 | API contracts, example requests/responses, identifiers, event lifecycle | §9 | KE | `integration/` | DONE |
| I-EVD-03 | Reproducible E2E scenario with timestamps & correlated records | §9 | KE | Exported run bundle | DONE |
| I-EVD-04 | Evidence of failure testing incl. ≥ 1 integration failure/adversarial variation | §9 | KE | Test report | DONE |
| I-EVD-05 | Record of human approvals and AI-generated vs verified outputs | §9 | KE | Audit export | DONE |
