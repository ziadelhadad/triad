# Cyber Pulse GRC and Resilience Platform

::: {.sub}
Standard-neutral governance, risk and compliance for the NileCart enterprise
:::

::: {.meta}
**CNC 419, IT Security and Risk Management**, Section 2, Fall 2026 · Instructor: Dr. Muhammad Hataba\
Egypt-Japan University of Science and Technology (E-JUST)
:::

| Team member | Student ID | Area in this project |
|---|---|---|
| Roqaia Ashraf Shehab | 320230125 | CNC 419 lead: ingestion, framework mapping, AI governance |
| Raneen Mohamed | 320230121 | Risk engine, optimizer, BIA, after-action review, dashboard |
| Khaled Hassan Ezz | 320230103 | API contracts and event store, reviewer of risk updates |
| Zeyad Mahmoud Elhadad | 320230091 | CNC 418 lead, source of the findings |
| Habiba Mahmoud Shehata | 320230107 | Team leader, CNC 411 lead, source of the incidents |

## 1. Overview

GRC work is often a spreadsheet that nobody updates between audits. Cyber Pulse keeps a live risk register instead. A verified attack raises an asset's risk, and a recorded containment lowers it. Each change shows its cause. The same platform compares regulations, picks safeguards within a budget, checks recovery targets and drafts the review after an incident.

In the joint run on 25 December 2026, the web shop's risk rose from 10 to 25 out of 25 as the Red Team's verified findings arrived. It fell to 2.5 after a human approved Blue's containment. Every number in this report comes from the project's code, and all company data is synthetic.

## 2. System architecture

![Figure 1. How the three course projects connect. This report covers the yellow box.](img/architecture.png)

| Module in `grc/app/` | What it does |
|---|---|
| `main.py` | API, schema validation, duplicate handling |
| `triad_grc/rag.py` | Control catalogue, document splitting, retrieval |
| `triad_grc/mapping.py` | Relationships between frameworks, gaps, conflicts, tracing |
| `triad_grc/risk.py`, `threat_model.py` | Risk scoring, live updates, single points of failure |
| `triad_grc/optimizer.py` | Best set of safeguards within a budget |
| `triad_grc/bia.py`, `aar.py` | Recovery checks, site choice, after-action review, notification deadlines |
| `triad_grc/governance.py` | Policy tiers, AI model register, supplier-clause check |

**Workflow across the three courses.** GRC publishes asset profiles. Red reports verified findings and Blue reports incidents, both tagged with the same `exercise_run_id`. GRC validates each event, recalculates the affected asset and shows the result in the dashboard.

## 3. Tools and standards

| Part | Choice |
|---|---|
| API and validation | Python 3.12, FastAPI, JSON Schema |
| Retrieval | Our own TF-IDF index over control texts, held in memory |
| Dashboard | HTML and JavaScript served by the API, no external libraries |
| Risk methods | ISO/IEC 27005 with NIST SP 800-30, and an OCTAVE Allegro style |
| Frameworks loaded | ISO/IEC 27001, ISO/IEC 42001, PCI-DSS, GDPR, NIST SP 800-53, Egypt's PDPL (Law 151 of 2020) |

The catalogue holds 18 representative controls with their identifiers and our own short paraphrases, because the ISO text is licensed. The proposal planned BGE-M3 embeddings, pgvector and PostgreSQL. We chose a small in-memory index that needs no model download and gives the same answer every time.

## 4. Pillar I: ingestion and governance

**New documents.** `extract_requirements()` splits a text at each article, section, clause or requirement. It gives every unit concept tags such as `mfa`, `logging` or `breach_notification`, and the unit can be mapped immediately. Section 5 shows this with a document the platform had never seen.

**Policy tiers.** One control becomes four linked documents with a named owner. This is the output for ISO 27001 A.5.17:

| Tier | Owner | Generated text |
|---|---|---|
| Executive mandate | Board / CEO | The organization shall establish and maintain controls for authentication information in line with ISO27001 A.5.17. The Board holds the CISO accountable. |
| Policy | CISO | It is the policy of the organization that authentication information is controlled, including multi-factor authentication. |
| Standard | Security Architect | Systems in scope must meet measurable requirements implementing A.5.17 (configuration baselines, logging, review cadence). |
| Procedure | Service Owner | Step-by-step operational instructions to satisfy the standard, with evidence captured for audit. |

The text comes from templates, so it is a consistent starting draft that an expert must complete.

**Governing our own AI.** The register, served at `/api/v1/governance/ai-models`, applies ISO 42001 ideas to the models in this project.

| Model | Limit on its autonomy | Human control |
|---|---|---|
| Red planner | Cannot decide that an attack worked. Can reach only lab targets. | A person reviews findings |
| Blue detector | Cannot contain a tier 1 or 2 asset, or disable an account, without approval | Approval gate, explanation on every alert |
| GRC mapping | Cannot make a mapping authoritative or accept a risk | An analyst confirms, conflicts go to a person |

All three use synthetic or public data only, which supports data minimization under GDPR and PDPL.

## 5. Framework mapping engine

Every control carries concept tags. The engine compares the sets of tags:

| Relationship | Rule |
|---|---|
| Equivalent | Both controls have the same concepts |
| Overlapping | At least half of all their concepts are shared |
| Partial | Some concepts are shared, but fewer than half |
| Framework-specific | No counterpart, reported by the gap check |

A control can map to many others. Each mapping stores its rationale and both source texts. Word similarity is calculated and shown, but it never decides the result. PCI-DSS 3.5 and NIST SC-13 show why. They use almost no common words, yet both require cryptography:

```json
{"source": "PCI-DSS:3.5", "target": "NIST-800-53:SC-13", "relationship": "overlapping",
 "shared_concepts": ["cryptography", "encryption"], "lexical_similarity": 0.0,
 "rationale": "PCI-DSS:3.5 and NIST-800-53:SC-13 both address cryptography, encryption; ..."}
```

**An unseen document.** The platform accepts one at `POST /api/v1/compliance/ingest-document` (raw text, or a PDF when `pypdf` is installed), so a reviewer can upload a regulation the system has never seen and get back its requirements, mappings, gaps and conflicts. We gave the engine a four-section payment regulation that we wrote for this test (`grc/standards/samples/`):

| Section of the new document | Strongest matches found |
|---|---|
| 1. Operators shall require multi-factor authentication for all remote access to payment systems. | ISO27001 A.5.17 (overlapping), PCI-DSS 8.4 (overlapping), NIST-800-53 AC-2 (partial) |
| 2. Security logs shall be retained for a minimum of 24 months and be available for monitoring. | ISO27001 A.8.16 (overlapping), PCI-DSS 10.2 (partial), PDPL Art.18 (partial), NIST-800-53 AU-2 (overlapping) |
| 3. Operators shall report any incident involving a breach of personal data within 72 hours. | ISO27001 A.5.24 (partial), GDPR Art.33 (equivalent), PDPL Art.7 (equivalent) |
| 4. Operators shall hold an annual tabletop exercise with their suppliers. | None |

Section 4 asks for a yearly exercise with suppliers. No concept tag covers that, so the engine finds nothing. A person must review it, and it is a good example of the limit of a fixed tag list.

**Gaps.** Compared with ISO 27001, the PCI-DSS controls 3.5, 8.4 and 10.2 all need protection of cardholder data, which has no counterpart in our ISO entries.

**Conflicts.** GDPR Article 17 gives people the right to have their data erased. PDPL Article 18 requires a sender of electronic marketing to keep the consent record for three years after the last message. For the same customer, an erasure request and the retention duty pull in opposite directions. The engine reports this pair to a person and does not choose a side. It also flagged Section 2 of the unseen document, which has its own minimum retention period.

![Figure 2. The flagged conflict and a framework comparison in the Cyber Pulse console.](img/grc-conflict.png)

**Traceability.** `trace()` returns a requirement, its mapped controls and whether it is fully covered. Each policy tier names the control it comes from. The link from a control to stored evidence and to a specific risk is still made by a person.

## 6. Pillar II: risk and threat modeling

**Two methods, one scale.** The analyst picks the method by name, and both return a score from 0 to 25. ISO 27005 with NIST 800-30 multiplies likelihood by impact. The OCTAVE Allegro style gives extra weight to impact. New methods can be registered without changing the engine.

**Live updates.** An asset starts at likelihood 2, and its impact follows from its criticality tier. A verified finding adds 1 to likelihood, or 2 if it has several steps. An unverified finding changes nothing. A containment reduces the remaining risk by its effectiveness on top of existing controls.

| Event for a tier 1 asset | Likelihood × impact | Remaining risk | Band |
|---|---|---|---|
| Starting point | 2 × 5 | 10 | Medium |
| Verified four-step finding | 4 × 5 | 20 | Critical |
| Another verified multi-step finding | 5 × 5 | 25 | Critical |
| Containment recorded | 5 × 5, controls 90% effective | 2.5 | Low |

The 90% combines 40% for having one control in place with 50% for this containment. These are assumed values, and they are generous for a single blocked address. A real organization would set them from its own control tests.

![Figure 3. The live risk register after the joint run. Yellow is the starting score from GRC, red shows verified findings and blue shows the containment.](img/grc-register.png){width=80%}

**Threats and dependencies.** Every finding carries a STRIDE category, such as Elevation of Privilege for the web chain. The dependency graph is built from the asset profiles. It shows that four services fail with the main database and two fail with the payment server, so both are marked as single points of failure.

![Figure 4. Dependencies between assets, and recovery time compared with tolerated downtime.](img/grc-spof-bia.png){width=80%}

## 7. Pillar III: risk treatment within a budget

Each candidate has a strategy (mitigate, transfer, avoid or accept), a cost and an expected risk reduction. The optimizer solves this as an exact 0/1 knapsack, so it finds the best combination and not only the best single item. Example with a budget of 30,000:

| Safeguard | Strategy | Cost | Risk points removed | Chosen |
|---|---|---|---|---|
| Web application firewall | Mitigate | 12,000 | 9 | Yes |
| Multi-factor login for administrators | Mitigate | 8,000 | 7 | Yes |
| Gateway for the chatbot | Mitigate | 9,000 | 5 | Yes |
| Endpoint monitoring on the payment server | Mitigate | 15,000 | 8 | No |
| Cyber insurance for the mobile API | Transfer | 10,000 | 4 | No |

The plan costs 29,000 and removes 21 points. We checked all 32 combinations by brute force and found the same optimum. The two risks left unfunded, on the payment server and the mobile API, are returned as risks to accept.

### Risk acceptance with sign-off

A risk that the budget leaves unfunded is not simply ignored. The platform records an acceptance request, keeps it `pending`, and only a named CISO or Risk Owner may sign it off. Every step is written to an audit trail. These lines are from the joint run:

```
POST /risk/acceptance            -> RA-0002 status=pending
POST .../approve (no role)       -> 403 a named CISO or Risk Owner must approve (send approved_by and role)
POST .../approve (CISO)          -> 200 status=accepted by=Habiba Mahmoud Shehata
audit trail: requested acceptance (Raneen Mohamed (Risk Owner)) | approved as CISO (Habiba Mahmoud Shehata)
```

The refusal in the middle is the control working: an approval with no named role is rejected. This covers the course requirement that a person, not the tool, owns the decision to accept a risk.

## 8. Pillar IV: continuity and post-incident review

**Two separate checks.** Recovery must fit the tolerated downtime: **RTO + WRT ≤ MTD**. RPO limits data loss and is checked on its own.

| Asset | RTO + WRT | MTD | Spare time | RPO | Result |
|---|---|---|---|---|---|
| Web shop | 120 + 60 = 180 min | 240 min | 60 min | 15 min | Valid |
| Mobile API | 240 + 120 = 360 min | 480 min | 120 min | 60 min | Valid |
| Domain controller | 60 + 30 = 90 min | 120 min | 30 min | 30 min | Valid |
| Payment server | 30 + 20 = 50 min | 60 min | 10 min | 0 min | Valid |
| Main database | 60 + 30 = 90 min | 120 min | 30 min | 5 min | Valid |
| *Test case* | 45 + 30 = 75 min | 60 min | −15 min | not set | **Two violations** |

The RPO check confirms that a limit is set. It does not yet compare the limit with a real backup schedule.

**Recovery site.** The platform picks the cheapest site that meets the RTO. For the web shop's 120 minutes and a budget of 5,000 it recommends a hot site at 4,000. With a budget of 2,000 it gives the same answer and marks it for escalation to the risk owner.

**Supplier clauses.** "The provider will use commercially reasonable efforts to restore service promptly" is rejected because it has two vague terms and no number. "The provider shall restore service within 4 hours, with 99.9% monthly uptime" is accepted.

**After-action review.** The review is built from Blue's incident record. This extract is from the joint run:

```json
"what_happened": "127.0.0.1 exercised 8 distinct web attack classes against nilecart (run EXR-20261225-RPT1)",
"what_worked": ["Detected in 0s (0.0 min) via RULE-WEBATTACK-01",
  "Human-in-the-loop sign-off by SOC analyst (test run) before high-impact action", ...],
"what_to_improve": ["Recovery not yet complete; track MTTR to close the incident"],
"policy_actions": ["Review controls on asset AST-WEB-SHOP given residual_status=contained"],
"notification_deadlines": {"GDPR": "2026-12-28T17:32:49.178465Z", "PDPL": "2026-12-28T17:32:49.178465Z"}
```

The times are near zero because a script performed the exercise. Both deadlines are 72 hours, as GDPR Article 33 and PDPL Article 7 require. PDPL also requires immediate notice when national security is affected, and notice to the affected people within three working days of the report to the Center. These extra duties are not in the timer yet.

### CSIRT escalation matrix

The platform also serves a fixed escalation matrix at `GET /api/v1/csirt/escalation`, so containment never stalls on "who do I call". Each severity maps to who is paged, how fast, and the next tier. It is served by the API only. The after-action review and the dashboard do not read it yet.

| Severity | Notify within | Who is paged | Next tier |
|---|---|---|---|
| P1 critical | 15 minutes | CISO, Incident Commander, On-call SecOps | Executive crisis team + legal (breach counsel) |
| P2 high | 1 hour | Incident Commander, On-call SecOps, Asset Owner | CISO if not contained within 4 hours |
| P3 medium | 4 hours | On-call SecOps, Asset Owner | Incident Commander if scope grows |
| P4 low | 1 business day | SecOps queue | Re-triage if repeated |

Breach cases add the regulatory clocks on top: 72 hours to the authority under GDPR Article 33 and PDPL Article 7.

## 9. Integration with Red and Blue

| Interface | Purpose |
|---|---|
| `GET /api/v1/assets/profile` | Criticality tier, MTD, RPO, applicable standards and scope for each asset |
| `POST /api/v1/findings` | Verified Red findings, including the full chain |
| `POST /api/v1/incidents` | Blue incidents with timings, containment and status |

Each event is checked against a versioned schema. These are the API's answers to a new event, the same event again, and a broken one:

```
200 {"accepted":true,"duplicate":false,"event_id":"6f1c2a9e-...","finding_id":"FND-0A1B2C3D4E5F"}
200 {"accepted":false,"duplicate":true,"event_id":"6f1c2a9e-..."}
422 {"rejected":true,"errors":["<root>: 'cwe_id' is a required property",
     "exploit_status: 'maybe' is not one of ['verified', 'rejected_unverified', 'partial']"]}
```

A repeated event cannot raise the risk twice, and a broken one never reaches the register. Every record has an `assurance` value that separates AI-generated, verified and human-approved information.

## 10. Safety, privacy and limitations

All assets, costs, clauses and incidents are synthetic, and no personal data is sent to an external model.

- **Small catalogue.** Eighteen controls show the method, not full coverage. A compliance expert must confirm any mapping.
- **Fixed concept tags.** Tags for new documents come from a keyword list, so unusual wording can be missed. Mapping accuracy was not measured against an expert reference set.
- **In-memory storage.** Restarting the service clears findings and incidents. The proposal planned PostgreSQL.
- **Assumed risk values.** Effectiveness and likelihood steps are fixed assumptions. CRAMM, MEHARI and EBIOS are not included.

## 11. Testing and SRS coverage

45 automated tests cover the GRC platform, and 33 more cover the integration, out of 181 for the whole project. All pass. They include both risk methods, valid and invalid recovery targets, the optimizer, the conflict, an unseen document, and storms of duplicate, late and malformed events.

The course names SRS items M01 to M12 and E01 to E08. We did not have the official list, so the codes below follow **our own mapping** in our SRS document (`docs/submission/SRS.md`). The other codes are in the CNC 418 and CNC 411 reports.

| Code | Requirement in our SRS | Status and section |
|--|------|--------|
| M01 | Publish asset criticality profiles | Done, section 9 |
| M10 | Ingest documents and map frameworks | Done, sections 4 and 5 |
| M11 | Risk engine, budget optimizer, recovery checks, sign-off | Done, sections 6 to 8 |
| M12 | Shared IDs and validated, repeat-safe events | Done, section 9 |
| E05 | Flag conflicting obligations | Done, section 5 |
| E06 | Survive duplicate, late and broken events | Done, sections 9 and 11 |
| E07 | After-action review with 72-hour deadlines | Done, section 8 |
| E08 | n8n workflows for approvals and alerts | Workflows exported in `integration/n8n/`, not used in the runs shown here |

## 12. Architecture decision records

### ADR 1. Freeze one event schema and ignore repeats

**Context.** Three subsystems were built in parallel, and messages can arrive twice or broken. **Decision.** Every event follows a versioned JSON Schema and has a unique `event_id`. The API rejects invalid events and ignores repeated ones. **Consequences.** A retry can never raise a risk twice, and teams could work against sample messages. A change to a field needs a new schema version agreed by all three.

### ADR 2. Map frameworks with concept tags, not a language model

**Context.** An auditor must be able to see why two controls were matched, and word similarity alone misleads. **Decision.** Shared concept tags decide the relationship. Word similarity is shown but never decides. **Consequences.** The same input always gives the same mapping, with its reason, at no cost per use. Unusual wording can be missed, as Section 4 of the unseen document in section 5 shows.

### ADR 3. A person owns every risk decision

**Context.** A tool cannot be accountable for accepting a risk or for choosing between two laws. **Decision.** Acceptance stays pending until a named CISO or Risk Owner approves it. Conflicts are reported and never resolved automatically. **Consequences.** Each decision has a name and an audit trail. The API trusts the role given in the request, so a real deployment needs a login.

### ADR 4. Recalculate risk from events held in memory

**Context.** The proposal planned PostgreSQL, but the demo must start cleanly on any laptop. **Decision.** GRC keeps received events in memory and recalculates the register from them on each request. **Consequences.** Every score can be explained by the events behind it, and a restart gives a clean exercise. Restarting also loses the history, so production use needs a database.

## 13. AI FinOps metrics

**GRC calls no language model at runtime**, so it uses no tokens and has no model cost. Mapping compares concept tags, retrieval uses a local TF-IDF index, and policies come from templates. The cost that remains is the CPU time of the container.

| Operation (measured) | Tokens | Model cost | Mean latency |
|------------|---|---|---|
| Ingest and map the four-section document in section 5 | 0 | 0 USD | 0.5 ms |
| Map one framework to another | 0 | 0 USD | 0.4 ms |
| Find conflicts across all frameworks | 0 | 0 USD | 0.3 ms |
| Recalculate the risk register, no events loaded | 0 | 0 USD | 0.01 ms |

We measured 100 or more calls of each operation inside the Python process on 25 December 2026. Network time is not included.

**The full exercise.** The other two projects each make one optional model call, both to Groq `openai/gpt-oss-120b`. Provider usage was not logged, so these figures are **estimates**:

| Model call, per run | Input tokens | Output tokens | Cost at list price | Latency |
|---|---|---|---|---|
| Red planner (CNC 418) | about 210 | about 370 | about 0.0003 USD | about 1 to 4 s |
| Blue triage (CNC 411) | about 610 | about 365 | about 0.0005 USD | about 1 to 4 s |
| GRC (CNC 419) | 0 | 0 | 0 USD | under 1 ms per operation |
| **Total** | about 820 | about 735 | **about 0.0008 USD** | about 2 to 8 s, plus up to 6.5 s of rate-limit spacing |

Output includes an assumed 300 hidden reasoning tokens per call. With both answers at the 2,048-token cap, a run would cost about 0.003 USD. Prices are Groq's on 25 December 2026: 0.33 USD per million input tokens and 0.71 USD per million output tokens ([Groq model page](https://console.groq.com/docs/model/openai/gpt-oss-120b)). On the free plan nothing is paid. The CNC 418 and CNC 411 reports explain the basis in full.

## 14. Deployment and user guide

```bash
cp .env.example .env && docker compose up -d --build
curl http://127.0.0.1:8019/api/v1/assets/profile
curl http://127.0.0.1:8019/api/v1/risk/register
curl "http://127.0.0.1:8019/api/v1/mappings?source=GDPR&target=ISO27001"
python -m pytest grc integration -q
```

The dashboard is at `http://127.0.0.1:8019/dashboard`, and the interactive API documentation is at `/docs`. Other endpoints are `/conflicts`, `/spofs`, `/compliance/ingest-document`, `/risk/acceptance` (and `/approve`), `/csirt/escalation`, `/governance/policy-hierarchy`, `/governance/ai-models` and `/governance/sla-audit`, all under `/api/v1`. GRC needs no key. The `.env` file only configures the optional language model.

## 15. Division of work

Ownership follows our signed team contract of 25 November 2026. Every member must be able to explain the whole project.

| Member | Responsibility in CNC 419 |
|---|---|
| Roqaia Ashraf Shehab (lead) | Document ingestion, framework mapping and conflict engine, ISO 42001 governance |
| Raneen Mohamed | Risk engine, treatment optimizer, BIA validator, after-action review, dashboard |
| Khaled Hassan Ezz | API contracts and event store, second reviewer of the risk-update logic |
| Zeyad Mahmoud Elhadad | Verified findings that feed the risk register |
| Habiba Mahmoud Shehata | Incident records that feed the risk register, submission |

**Use of AI assistants.** An AI coding assistant (Claude Code) was used to write code, tests and drafts of this report.
