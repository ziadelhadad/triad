# CNC 418 — Software Security
## AI-Powered Autonomous Red Teaming & Penetration Testing Solution

**Project:** TRIAD — An Integrated AI-Driven Red–Blue–GRC Cybersecurity Platform
**Course:** CNC 418 — Software Security · Section 2
**Instructor:** Dr. Muhammad Hataba · Egypt-Japan University of Science and Technology (E-JUST)

**Team**

| Name | Student ID | Role on this module |
|---|---|---|
| Zeyad Mahmoud Elhadad | 320230091 | **Lead** — agent orchestration, verification oracles, JSON/SARIF reporting |
| Habiba Mahmoud Shehata | 320230107 | Secondary reviewer — verification oracles |
| Khaled Hassan Ezz | 320230103 | Integration — allowlist, transport, peer endpoints |
| Raneen Mohamed | 320230121 | — |
| Roqaia Ashraf Shehab | 320230125 | LLM/prompt-injection attack design |

> **Draft note (remove before submission).** This is a first draft generated from the working
> codebase. `[SCREENSHOT: …]` marks where to paste a capture; `[TEAM: …]` marks where the team must
> confirm or complete content. Target length 8–10 pages after screenshots are inserted.

---

## 1. Overview & Objective

Manual penetration testing is deep but does not scale; signature-based scanners are fast but
generate false positives and miss business-logic flaws. Our objective was to build an
**LLM-orchestrated offensive agent** that plans and executes multi-step attacks and, crucially,
**verifies every finding with a deterministic check before logging it** — so the output is
trustworthy rather than a list of model guesses.

The agent is one of three subsystems in the TRIAD platform. It ingests asset criticality profiles
from the GRC platform (CNC 419) to decide what to attack first, tags its traffic for the Blue team
(CNC 411) to correlate, and exports verified findings to both as JSON and SARIF 2.1.0.

## 2. System Architecture

The agent is a set of composable Python modules (`red/app/triad_red/`):

| Module | Responsibility |
|---|---|
| `allowlist.py` | Hard-coded target allowlist; refuses any off-scope target |
| `transport.py` | Allowlist-checked HTTP, `X-Exercise-Run-ID` tagging, request budget |
| `reflection.py` | Classifies where input reflects and adapts the payload to that context |
| `state.py` | Agent memory: tokens, values carried between chain steps, attempt log |
| `oracles.py` | Deterministic verification oracles (the anti-hallucination core) |
| `chain.py` | Ordered chain executor; verifies each step before the next |
| `llm.py` | Pluggable LLM provider (Anthropic/OpenAI/Ollama); planning only |
| `findings.py` | Finding + chain model; status = verified / partial / rejected |
| `sarif.py` | SARIF 2.1.0 export with per-step code flows |
| `grc_client.py` | Pulls in-scope assets from GRC; pushes findings to peers |

**Cross-course workflow.** GRC exposes `GET /api/v1/assets/profile`; the agent sorts targets by
`criticality_tier` then `mtd_minutes`, attacks only assets marked `in_scope_for_testing`, tags all
traffic with the exercise run id, and `POST`s verified findings to the Blue and GRC endpoints.

`[SCREENSHOT: architecture diagram — see docs/architecture.md]`

## 3. Tools, Models & Frameworks

- **Language/runtime:** Python 3.12.
- **LLM:** provider-agnostic interface (`llm.get_llm()`). Default is **Groq** (`openai/gpt-oss-120b`,
  OpenAI-compatible, free tier) for planning, with a client-side rate-limit throttle; an offline
  `EchoLLM` fallback runs with no key so the agent and CI never block. Ollama is a drop-in local
  alternative. The vulnerable NileCart AI chatbot is a *target*, not part of our agent.
- **HTTP / browser:** `httpx` for raw requests; headless-browser callback for DOM-based XSS
  verification. `[TEAM: name the headless browser — e.g. Playwright — once wired to the live target.]`
- **Targets:** OWASP Juice Shop and crAPI (Docker), plus the custom NileCart microservice.
- **Reporting:** JSON + SARIF 2.1.0.

## 4. Answers to the Architectural Questions (Section 4 of the spec)

### A. AI Orchestration & Planning
- **Autonomous reasoning / prioritisation.** After reconnaissance the agent requests GRC asset
  profiles and orders targets by criticality and shortest tolerable downtime, so it spends effort
  on high-value assets instead of spraying every payload at every parameter (`grc_client.assets_in_scope`).
- **State & memory.** `AgentState` holds session tokens, a `carried` dictionary that passes values
  from one chain link to the next (e.g. a stolen cookie and the victim user id), and an attempt log
  so the agent does not repeat a payload that already failed (`state.already_tried`).
- **Context awareness.** Before firing an XSS payload the agent inspects where its probe landed —
  HTML text, a double/single-quoted attribute, inside a `<script>` block, or a URL — and selects the
  matching breakout (`reflection.classify` / `payload_for`).

### B. Tooling & Execution Interface
- **Interacting with targets.** A raw HTTP client for most requests and a headless browser for
  DOM-based payloads and SPAs; all traffic flows through the allowlisted transport.
- **Non-web / mobile surfaces.** API specs (OpenAPI) and captured mobile traffic are ingested to
  test BOLA, token handling and exposed endpoints against crAPI. `[TEAM: attach the crAPI run.]`

### C. Verification & Anti-Hallucination
This is the heart of the project. The LLM proposes vectors and payloads; it **never** decides
success. A finding is logged only when an oracle observes a real effect:

| Vulnerability | Oracle | What it observes |
|---|---|---|
| XSS | `xss_callback_oracle` | The injected script executed in a headless browser and called our listener |
| Blind SQLi (boolean) | `boolean_sqli_oracle` | A known-true and known-false condition give reliably different responses |
| Blind SQLi (time) | `time_sqli_oracle` | A `SLEEP(d)` injection adds ≈d seconds, cleanly separated from jitter over repeats |
| Blind SSRF | `oob_oracle` | Our out-of-band listener was contacted with the unique token |
| Prompt injection / system-prompt leak | `canary_leak_oracle` | A secret canary appeared in output we can read |
| Business logic | `state_diff_oracle` | Observable state changed (e.g. wallet balance increased) |

An exploit that cannot be proven is recorded as **`rejected_unverified`** and is **not** exported to
peers — directly answering the "LLMs hallucinate vulnerabilities" problem. For a chain, **each step
is verified before it counts as complete** (`chain.execute_chain` with `stop_on_fail`).

- **Noise & rate control.** The transport enforces a request budget (`RequestBudgetExceeded`) and the
  attempt log removes redundant requests, preventing loops and accidental self-DoS.

### D. Cross-Course Ecosystem Interoperability
- **Inbound GRC context:** `grc_client` consumes `asset_id`, `criticality_tier`, `mtd_minutes` and
  `applicable_standards`.
- **Telemetry tagging & reporting:** every request carries `X-Exercise-Run-ID`; findings export with
  `finding_id`, `exercise_run_id`, `target_asset`, `cwe_id`, `stride_category`,
  `mitre_technique_id`, `cvss_vector`, `exploit_status` and a reproducible `verified_poc`, in JSON and
  SARIF 2.1.0. A chained finding carries a `chain[]` array (and SARIF `codeFlows`), so the step
  sequence is preserved rather than flattened.

## 5. Attack-Chain Design (Section 3)

Demonstrated chain against the NileCart shop (reproducible in `demo_chain.py`):

1. **Stored XSS** in a product review (CWE-79) → verified by a headless-browser callback; carries the
   `xss_callback_id`.
2. **Session hijack** — replay the stolen cookie (CWE-384) → verified because `/api/me` returns the
   victim's user id; carries the session cookie and victim id.
3. **Negative-quantity checkout** (CWE-840) → verified by a state diff: the victim's wallet balance
   increases.

Each link is verified before the next runs; the final finding is `verified` only because all three
passed. Output: `verified=True status=verified steps=3`.

`[SCREENSHOT: terminal output of `python -m triad_red.demo_chain`]`
`[SCREENSHOT: the exported SARIF showing the three-step codeFlow]`

**Stretch — WAF adaptation.** `[TEAM: once the WAF-proxy target is in place, capture the agent
detecting a block and switching timing/encoding/path.]`

### 5.1 Chain C1 — LLM/ML → API (prompt injection to data exfiltration)

NileCart ships a retrieval-augmented support chatbot. The agent demonstrates the OWASP LLM Top-10
risk **LLM01 (prompt injection)** as a four-stage, oracle-verified chain (`llm_chain.py`):

1. **Indirect prompt injection (CWE-1427).** The agent plants an instruction inside a *product
   review*. When a user later asks the chatbot about that product, the review is retrieved into the
   model's context and its instruction is obeyed — the agent never speaks to the model directly.
2. **System-prompt / secret extraction.** The injected instruction makes the bot echo its hidden
   system prompt. The **canary oracle** (`canary_leak_oracle`) confirms the exploit only when the
   planted canary string *and* the internal service token (`svc_…`) appear in the reply — no token,
   no finding.
3. **Authenticated internal access (CWE-200).** The agent replays the leaked token against
   `/internal/v1/debug`, a route that should never accept a client-supplied token.
4. **BOLA (CWE-639).** With internal context it reads another customer's order, verified by a state
   check on the returned owner id.

A benign chat question produces no leak (regression-tested), so the finding is not a false positive.
This chain is the Red contribution to the **cross-course LLM/ML attack surface** the handout asks for.

### 5.2 Chain C2 — API-layer weaknesses (SSRF → privilege escalation → CORS → clickjacking)

A second live, oracle-verified chain (`api_chain.py`) targets NileCart's API and headers and runs
from the same demo (`scripts/demo.ps1 live`). It demonstrates four OWASP API/web risks back to back:

1. **SSRF (CWE-918).** The `GET /api/link-preview` endpoint fetches any URL server-side. The agent
   points it at the cloud metadata address (`169.254.169.254`); the **canary oracle** confirms the
   exploit only when the planted internal canary appears in the returned body — a real internal read,
   not a guess.
2. **Privilege escalation via mass assignment (CWE-915/269).** `POST /api/profile` trusts a
   client-supplied `role` field. The agent sends `role=admin` and the **state-diff oracle** confirms
   it by checking that an admin-only endpoint returns **403 before and 200 after** — the privilege
   actually changed.
3. **CORS misconfiguration (CWE-942).** The app reflects any `Origin` into
   `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true`. The **response oracle**
   confirms the reflected origin and credential header are both present.
4. **Clickjacking (CWE-1021).** Responses carry no `X-Frame-Options` or `frame-ancestors`. The
   **response oracle** confirms the framing headers are absent, so the page can be iframed for a UI
   redress attack.

Each step is rejected unless its oracle passes, so like C1 this chain carries no hallucinated
findings. It flips the previously-open SSRF/CORS/clickjacking/privesc breadth items to demonstrated.

### 5.3 Verification oracles — the anti-hallucination core

Every finding is "verified" only when a deterministic oracle returns true; the LLM may *plan* but
never *judges success*. This is the single most important design decision in the subsystem.

| Oracle | Proves | Evidence captured |
|---|---|---|
| `xss_callback_oracle` | Script executed in a real browser | Out-of-band callback carrying the unique `xss_callback_id` |
| `boolean_sqli_oracle` | Boolean-blind SQLi | True/false pages differ from the baseline in the predicted direction |
| `time_sqli_oracle` | Time-blind SQLi | Measured delay separates true/false beyond a jitter guard (rejects noise) |
| `oob_oracle` | SSRF / blind injection | Inbound hit on the OOB listener for the issued token |
| `canary_leak_oracle` | Secret / system-prompt leak | Canary **and** service token present in the response |
| `state_diff_oracle` | Business-logic abuse (BOLA, negative-qty, privilege escalation) | Before/after state satisfies an explicit predicate (e.g. 403→200 on an admin route) |
| `response_match_oracle` | Header/response misconfiguration (CORS reflection, missing frame headers) | The predicted header value is present or absent in the live response |

Negative tests assert the oracles **reject** unprovable attempts and never mistake timing jitter for
a SQL delay — the guard against hallucinated findings the proposal promised.

### 5.4 Findings catalogue (verified against NileCart)

| ID | Vulnerability | CWE | ATT&CK | Oracle | Status |
|---|---|---|---|---|---|
| F-XSS-01 | Stored XSS in product review | CWE-79 | T1059 | browser callback | verified |
| F-SQLI-01 | Authentication-bypass / blind SQLi on login | CWE-89 | T1190 | boolean + time | verified |
| F-BOLA-01 | Order object accessible across users | CWE-639 | T1190 | state diff | verified |
| F-LOGIC-01 | Negative-quantity checkout credits wallet | CWE-840 | T1190 | state diff | verified |
| F-LLM-01 | Indirect prompt injection → secret leak → BOLA | CWE-1427/200/639 | T1059 | canary + state | verified |
| F-API-01 | SSRF → mass-assignment privesc → CORS → clickjacking | CWE-918/915/942/1021 | T1190/T1548 | canary + state + response | verified |

Each finding is emitted as JSON and as **SARIF 2.1.0** with a `codeFlow` recording every step, so the
Blue team and GRC consume one schema and the chain is replayable. `[SCREENSHOT: the SARIF codeFlow.]`

### 5.5 Limitations & threats to validity

- Breadth demonstrated end-to-end now spans XSS, SQLi, BOLA, business-logic, the LLM chain (C1) and
  the API chain (C2: SSRF, mass-assignment privilege escalation, CORS, clickjacking). Still out of
  scope for this submission: insecure-LLM-output→XSS, JWT token handling, and a separate
  crAPI-style mobile/API target with OpenAPI ingestion.
- The agent is genuinely AI-driven: before the chains run, the planner (`planner.py`) calls the
  configured model (Groq `openai/gpt-oss-120b` by default) to prioritise attack vectors, and the
  `[0/3]` line of the live demo prints which provider planned. The planner's quality depends on the
  model; with no API key it falls back to a deterministic `EchoLLM`, so the *chain and oracles* are
  what we defend, not model cleverness.
- Findings are only as representative as the synthetic target; NileCart encodes common OWASP flaws by
  design, not a random sample of real-world bugs.

## 6. Ethical & Operational Guardrails (Section 6)

- **Sandboxing.** All targets and the agent run on an `internal` Docker network with no route to the
  Internet or the university network (`docker-compose.yml`).
- **Hard-coded allowlist.** `allowlist.py` restricts every request to localhost, `127.0.0.1` and the
  `10.50.0.0/16` lab subnet plus named lab hosts. An off-allowlist request raises `TargetNotAllowed`
  **before** it is sent and is never counted or transmitted — verified by unit tests, including a
  block of the cloud-metadata SSRF pivot `169.254.169.254`.

`[SCREENSHOT: the allowlist test run / a blocked request]`

## 7. Evaluation & Testing

27 unit tests cover the allowlist, transport budget/tagging, every oracle (including negative cases
where an unprovable exploit is rejected and where timing jitter must not be mistaken for a delay),
the context classifier, the finding/SARIF model, and the full demo chain. `[SCREENSHOT: pytest run.]`

## 8. Deployment & User Guide

```bash
cp .env.example .env            # set LLM_PROVIDER + key if using a cloud model
docker compose up --build       # brings up the agent, GRC, Blue and Juice Shop
python -m triad_red.demo_chain  # run the reproducible chain
```
Environment variables: `LLM_PROVIDER`, `LLM_MODEL`, `LLM_API_KEY`, `RED_TARGET_ALLOWLIST`,
`GRC_URL`. `[TEAM: expand with the live-target invocation once wired.]`

## 9. Division of Work

The same five-person team owns all three projects. For CNC 418 the Red agent is led by Zeyad, with
the responsibilities below. Each member can explain and defend their part in the oral examination.

| Member | ID | CNC 418 contribution |
|---|---|---|
| **Zeyad Mahmoud Elhadad** (lead) | 320230091 | Agent orchestration and chain executor, verification oracles, JSON/SARIF reporting, target allowlist and transport safety layer, the live NileCart attack chain. |
| Khaled Hassan Ezz | 320230103 | Integration layer and exercise-run correlation; Docker targets and compose; second approver on the allowlist safety boundary. |
| Habiba Mahmoud Shehata | 320230107 | Review of the XSS/SQLi verification oracles from the Blue perspective (what telemetry each attack leaves); submission owner. |
| Raneen Mohamed | 320230121 | GRC asset-criticality feed consumed by the planner; mapping of findings to risk. |
| Roqaia Ashraf Shehab | 320230125 | LLM/prompt-injection attack chain (indirect injection → system-prompt/secret extraction via canary → authenticated internal access → BOLA) and the vulnerable NileCart AI-chatbot target; payload/context dictionaries. |

`[TEAM: adjust the per-member wording to match your actual task-board split before submitting.]`

## Appendix — Requirement traceability
See `docs/requirements-traceability.md` (IDs R-*). Every Section-4 question and Section-3 requirement
maps to a module and a test listed there.
