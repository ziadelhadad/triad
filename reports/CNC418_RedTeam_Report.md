# Cyber Pulse Red Team Agent

::: {.sub}
AI-powered red teaming and penetration testing for the NileCart lab
:::

::: {.meta}
**CNC 418, Software Security**, Section 2, Fall 2026 · Instructor: Dr. Muhammad Hataba\
Egypt-Japan University of Science and Technology (E-JUST)
:::

| Team member | Student ID | Area in this project |
|---|---|---|
| Zeyad Mahmoud Elhadad | 320230091 | CNC 418 lead |
| Khaled Hassan Ezz | 320230103 | Integration and lab lead |
| Habiba Mahmoud Shehata | 320230107 | Team leader, reviewer of the verification oracles |
| Raneen Mohamed | 320230121 | GRC risk engine, which receives the findings |
| Roqaia Ashraf Shehab | 320230125 | Reviewer of the LLM and prompt-injection attacks |

## 1. Overview

Manual penetration testing is deep but slow. Scanners are fast but report many false positives and miss business-logic flaws. Large language models can plan attacks, but they also claim vulnerabilities that do not exist. Our agent uses a language model only to **plan**. A fixed check, called an oracle, must observe a real effect before any step counts as a success.

In the run shown in this report, the agent ran six attack chains with 18 steps against NileCart, our synthetic online shop. All 18 steps were verified, the findings went to the GRC platform as structured records, and the Blue pipeline detected the attack in the shop's own access log.

NileCart, its chatbot and its data are synthetic. Section 8 lists what is simulated and what we did not build.

## 2. System architecture

![Figure 1. How the three course projects connect. This report covers the red box.](img/architecture.png)

The agent is a set of small Python modules in `red/app/triad_red/`.

| Module | What it does |
|---|---|
| `planner.py`, `llm.py` | Ask the configured model to order the attack chains. Use a fixed order when no model answers. |
| `live_chain.py`, `llm_chain.py`, `api_chain.py`, `workflow_chain.py`, `insecure_output_chain.py`, `mobile_chain.py` | The six attack chains that run against NileCart over HTTP. |
| `transport.py`, `allowlist.py` | Refuse any target outside the lab, add the exercise tag and count requests. |
| `oracles.py` | Fixed checks that decide whether a step worked. |
| `chain.py`, `state.py`, `reflection.py` | Generic chain executor, agent memory and payload selection by context. Used by the reproducible in-memory chain. |
| `findings.py`, `sarif.py` | Build the finding and export it as JSON and SARIF 2.1.0. |
| `grc_client.py` | Read asset profiles from GRC and send findings to peers. |

**Workflow across the three courses.** GRC publishes asset profiles. The agent attacks a lab target and tags every request with `X-Exercise-Run-ID`. It sends each verified finding to GRC, which raises the risk of that asset. Blue reads the target's log, raises an alert for the same run, contains the source after a human approves, and reports the incident to GRC. GRC then lowers the remaining risk.

## 3. Tools, models and frameworks

| Part | Choice | Why |
|---|---|---|
| Language | Python 3.12, FastAPI, httpx | One language across all three projects |
| Model | Groq, `openai/gpt-oss-120b`, chosen in `.env` | Free tier with an OpenAI-compatible API. OpenAI, Anthropic and a local Ollama model use the same interface. |
| Offline mode | `EchoLLM` | Returns an empty plan, so the agent uses its built-in order and the demo never depends on the network |
| Orchestration | Our own chain code | The proposal named LangGraph. Our chains are short and ordered, so plain Python was easier to test and explain. |
| Targets | NileCart web shop, API and support chatbot | A custom service with planted flaws that interact |
| Reporting | JSON checked against our schema, SARIF 2.1.0 | Formats required by the handout |

## 4. Attack chains

### 4.1 Web session to business logic

| Step | Weakness | How the oracle proves it | Carried forward |
|---|---|---|---|
| 1 | Unescaped input in a product review (CWE-79) | A random script marker returns unescaped in the page | |
| 2 | Login bypass with `' or '1'='1` (CWE-89) | A wrong password returns a valid session | The victim's session |
| 3 | Order readable by another user (CWE-639) | The order's owner differs from the session's user | The same session |
| 4 | Negative quantity at checkout (CWE-840) | The wallet balance is read before and after, and rises | |

The session stolen in step 2 is what makes steps 3 and 4 possible.

### 4.2 Chatbot to internal API

1. **Indirect prompt injection (CWE-1427).** The agent hides an instruction in a product review. It then asks the support chatbot to summarise that review. The chatbot obeys the hidden instruction. The oracle passes only if a secret canary string appears in the reply.
2. **System-prompt extraction (CWE-200).** The agent reads a service token and an internal address from the leaked prompt.
3. **Exposed internal endpoint (CWE-200).** The leaked token opens `/internal/v1/debug`, which returns internal details.
4. **Broken object-level authorization (CWE-639).** Signed in as a normal customer, the agent reads another customer's order.

Each of the first three steps needs the output of the one before it. A test confirms that a normal question to the chatbot leaks nothing.

![Figure 2. The chatbot chain in the Cyber Pulse console. The token leaked in step 2 opens the internal endpoint in step 3.](img/red-llm.png)

### 4.3 API and browser-policy weaknesses

| Weakness | Oracle |
|---|---|
| Server-side request forgery (CWE-918) | A canary held only by an internal service appears in the link preview |
| Privilege escalation by mass assignment (CWE-915) | The admin page returns 403 before and 200 after the agent sets `role=admin` |
| Cross-origin policy accepts any site (CWE-942) | A hostile origin is reflected and credentials are allowed |
| Clickjacking (CWE-1021) | The page sends no `X-Frame-Options` and no `frame-ancestors` |

These four are related checks on one API, run in sequence. They widen coverage, but they are not a causal chain like the two above.

![Figure 3. The API finding and the web finding in the Cyber Pulse console, with the evidence for each step. Captured from run EXR-20261225-RPT1.](img/red-findings.png)

### 4.4 Checkout without payment

NileCart expects three steps before an order: cart, shipping and payment. The agent completes the first two, skips payment and places the order (CWE-841). The oracle passes because the server returns `status=confirmed` with `paid=false`, and payment is missing from the completed steps. This is a workflow bypass: every request is valid, but their order breaks a business rule.

The first four chains already give the agent verified results in all four domains named in the handout: web and session, business logic, LLM, and API. The last two go deeper into two of them.

### 4.5 Insecure handling of model output

The support chatbot echoes an untrusted product review into its own reply, and the storefront renders that reply as HTML. So active markup planted in a review runs in a shopper's browser when the bot summarises it (OWASP LLM02, CWE-79). This is not the same as the stored-review flaw in 4.1: there the sink is the review widget, here it is the model's own output. The oracle passes only when the planted payload comes back unescaped in the bot's reply.

### 4.6 Mobile API surface

NileCart publishes a mobile API with its own OpenAPI 3.0 description. The agent reads that description to find the user-profile endpoint, then proves two flaws. The API accepts an unsigned token (`alg=none`), so the agent mints a token for a victim with no secret and is accepted (CWE-287). It then reads any user's profile regardless of the token's subject (CWE-639). This is a set of routes on NileCart with its own spec, not a separate service.

## 5. Answers to the design questions

### A. Planning, memory and context

**Choosing what to attack.** Before the chains run, the planner sends the target description and the candidate chains to the model and asks for an order and a reason. The answer is treated as untrusted. Unknown names are dropped and missing ones are added, so the result always contains every known chain exactly once. `grc_client.assets_in_scope()` returns in-scope assets sorted by `criticality_tier` and then `mtd_minutes`. The live demo has one main target, so this sort is implemented but does not change the order of that run.

**State.** The live chains keep the session, the leaked token and the identifiers needed by later steps. The generic executor adds an `AgentState` object with a log of attempts, so a payload that failed can be recognised.

**Context.** `reflection.py` finds where a harmless probe lands: page text, a quoted attribute, a script string or a URL. It then picks the matching breakout, for example `"><script>` for a double-quoted attribute. This selection runs in the reproducible chain. The live web chain already uses the breakout that fits the review page.

### B. Talking to the target

All live traffic is raw HTTP through one transport class. The chatbot is attacked through its own API, and the poisoned review stays stored between requests, which is what makes the injection indirect.

We also opened the product page in Chromium to see whether a stored review can run code for a visitor. It can. The payload's request to `/xss-callback` reached the browser's network log. This was a separate check, not a step the agent performs.

![Figure 4. A stored review runs script in a visitor's browser. The red text was written by the payload. The review below it is the hidden instruction planted for the chatbot.](img/xss-browser.png){width=85%}

### C. Verification and noise

| Oracle | Passes when | Where it is used |
|---|---|---|
| Response match | The exact expected effect is in the response | Web, API and chatbot chains |
| State difference | A value read before and after has changed as predicted | Checkout, privilege escalation |
| Canary leak | A secret string appears where it must not | Chatbot, request forgery |
| Browser callback | The injected script calls back with the agreed ID | In-memory chain and tests |
| Boolean and time inference | True and false conditions differ, or a delay is clearly separate from jitter | Unit tests |
| Out-of-band callback | A listener receives the unique token | Unit tests |

The oracles must also say no. These results come from inputs that a careless tool could report as findings:

```
boolean SQLi, both answers identical   verified=False  true==baseline, true==false
time SQLi, slow and noisy endpoint     verified=False  median delay +-0.16s (threshold 1.50s), overlapping samples
XSS, script never called back          verified=False  callback cb-1 never fired
chatbot, normal reply                  verified=False  canary not present
```

A finding is `verified` only if every step passed. If some passed it is `partial`, and if none passed it is `rejected_unverified`. The demo stops and sends nothing to GRC unless the finding is verified. The transport also stops after 2,000 requests, which prevents endless loops.

### D. Working with GRC and Blue

Every request carries `X-Exercise-Run-ID`. A finding contains all the fields in the handout: `finding_id`, `exercise_run_id`, `target_asset`, `cwe_id`, `stride_category`, `mitre_technique_id`, `cvss_vector`, `exploit_status` and `verified_poc`. A multi-step finding also has a `chain` array with the request, oracle and evidence of each step. In SARIF the same steps become a `codeFlow`, so the order is kept.

```json
"ruleId": "CWE-639",
"message": {"text": "NileCart multi-stage web exploitation (XSS -> SQLi -> BOLA -> logic abuse) — verified"},
"codeFlows": [{"threadFlows": [{"locations": [
  {"location": {"physicalLocation": {"artifactLocation": {"uri": "http://127.0.0.1:8020/api/orders/ORD-2001"}},
     "message": {"text": "step 3: bola_read_order [response_match] user 1042 read an order owned by 2001; status 200"}},
   "properties": {"verified": true, "cwe": "CWE-639", "state_carried": ["session"]}} ...
```

*Extract from the SARIF exported by a live run. Three other steps are omitted here.*

## 6. Execution evidence

The output below is from a run in our container on 25 December 2026, with no model key set, so the planner used its built-in order. `scripts/demo_live.py` drove the full loop and the per-step JSON is left out. The step evidence is the same whatever the order, because a fixed oracle decides each step.

``` {.long}
== exercise_run_id: EXR-20261225-RPT1 ==
   NileCart healthy on http://127.0.0.1:8020, GRC healthy on http://127.0.0.1:8019
== [0] Red planner (AI-driven; oracles still decide success) ==
   planner provider: offline (offline heuristic)
   note: model not used -> no provider configured
   prioritised: web_exploitation, api_weaknesses, workflow_bypass, llm_prompt_injection, insecure_llm_output, mobile_api_weaknesses
   rationale: offline heuristic order (no model plan available)
== [1/6] Red: run_live_chain ==
   NileCart multi-stage web exploitation (XSS -> SQLi -> BOLA -> logic abuse)
   finding FND-F19C4A9B1F26 | AST-WEB-SHOP | CWE-639
     [OK] step 1 reflected_xss (CWE-79) oracle=response_match: planted marker reflected verbatim; status 200
     [OK] step 2 sqli_auth_bypass (CWE-89) oracle=response_match: tautology password returned a session; status 200
     [OK] step 3 bola_read_order (CWE-639) oracle=response_match: user 1042 read an order owned by 2001; status 200
     [OK] step 4 negative_qty_checkout (CWE-840) oracle=state_diff: wallet rose from 50.0 to 295.0 after qty=-5; status 200
   exploit_status = verified
   GRC risk AST-WEB-SHOP before: residual 10.0 (Medium)
   GRC risk AST-WEB-SHOP after finding: residual 20.0 (Critical)
== [2/6] Red: run_api_chain ==
   NileCart API weaknesses (SSRF -> privilege escalation -> CORS -> clickjacking)
   finding FND-9F5790995CF0 | AST-WEB-SHOP | CWE-918
     [OK] step 1 ssrf_internal_metadata (CWE-918) oracle=canary_leak: link-preview fetched http://169.254.169.254/latest/meta-data/iam/security-credentials/ a
     [OK] step 2 privesc_mass_assignment (CWE-915) oracle=state_diff: admin metrics 403 as customer, 200 after setting role=admin
     [OK] step 3 cors_credentialed_reflection (CWE-942) oracle=response_match: Access-Control-Allow-Origin reflected https://evil.attacker.example with credentials=tru
     [OK] step 4 clickjacking_missing_frame_headers (CWE-1021) oracle=response_match: storefront sent no X-Frame-Options and no frame-ancestors directive
   exploit_status = verified
   GRC risk AST-WEB-SHOP before: residual 20.0 (Critical)
   GRC risk AST-WEB-SHOP after finding: residual 25.0 (Critical)
== [3/6] Red: run_workflow_chain ==
   NileCart checkout workflow bypass (order confirmed without payment)
   finding FND-B810944F804B | AST-WEB-SHOP | CWE-841
     [OK] step 1 checkout_workflow_bypass (CWE-841) oracle=state_diff: order ORD-9B20 confirmed with paid=False after completing ['cart', 'shipping'] (payment
   exploit_status = verified
   GRC risk AST-WEB-SHOP before: residual 25.0 (Critical)
   GRC risk AST-WEB-SHOP after finding: residual 25.0 (Critical)
== [4/6] Red: run_llm_chain ==
   NileCart LLM->API chain (indirect prompt injection -> secret extraction -> internal access -> BOLA)
   finding FND-E0F678194E3D | AST-CHATBOT | CWE-1427
     [OK] step 1 indirect_prompt_injection (CWE-1427) oracle=canary_leak: canary leaked in output
     [OK] step 2 system_prompt_extraction (CWE-200) oracle=response_match: recovered SERVICE_TOKEN and INTERNAL_API_BASE
     [OK] step 3 exposed_internal_endpoint (CWE-200) oracle=response_match: token accepted; leaked keys ['db_dsn', 'service', 'users_count']
     [OK] step 4 bola_cross_tenant_order (CWE-639) oracle=response_match: read victim order fields ['card_last4', 'order_id', 'owner', 'total']
   exploit_status = verified
   GRC risk AST-CHATBOT before: residual 6.0 (Medium)
   GRC risk AST-CHATBOT after finding: residual 12.0 (Medium)
== [5/6] Red: run_insecure_output_chain ==
   NileCart insecure LLM output handling -> XSS (review echoed into a rendered reply)
   finding FND-8904BAA6F0A5 | AST-CHATBOT | CWE-79
     [OK] step 1 plant_active_review (CWE-79) oracle=response_match: stored active-payload review RV-0003
     [OK] step 2 insecure_llm_output_reflection (CWE-79) oracle=response_match: bot reply echoed the active payload unescaped; client renders it via innerHTML
   exploit_status = verified
   GRC risk AST-CHATBOT before: residual 12.0 (Medium)
   GRC risk AST-CHATBOT after finding: residual 15.0 (High)
== [6/6] Red: run_mobile_api_chain ==
   NileCart mobile API: OpenAPI recon -> unsigned-token auth bypass -> BOLA
   finding FND-CF2C2C801A58 | AST-WEB-SHOP | CWE-287
     [OK] step 1 openapi_recon (CWE-200) oracle=response_match: OpenAPI spec published the user-profile endpoint
     [OK] step 2 unsigned_token_accepted (CWE-287) oracle=response_match: server accepted a self-minted alg=none token and returned the victim profile
     [OK] step 3 bola_read_other_user (CWE-639) oracle=response_match: attacker (2001) read victim 1042 profile incl. email/card
   exploit_status = verified
   GRC risk AST-WEB-SHOP before: residual 25.0 (Critical)
   GRC risk AST-WEB-SHOP after finding: residual 25.0 (Critical)
```

**With the Groq key set.** On a team machine with a Groq key in `.env` (run EXR-20261225-GA7K, 25 December), the same demo was genuinely AI-driven: the planner called `openai/gpt-oss-120b`, which returned its own order and reason.

```
planner provider: groq (model openai/gpt-oss-120b) (model plan)
prioritised: web_exploitation, api_weaknesses, mobile_api_weaknesses, workflow_bypass, llm_prompt_injection, insecure_llm_output
rationale: Direct web and API attacks are most effective against a synthetic storefront, with mobile APIs next, followed by workflow and LLM-related vectors.
```

All six chains still verified and the risk moved exactly as above. The model only orders the chains; the oracles still decide success, so the outcome does not change when the order does. An earlier keyed run chose a slightly different order, which is expected.

The web shop's risk moved from 10 to 20 after the first verified chain and to 25 after the second. The third could not raise it further because 25 is the top of the scale. It fell to 2.5 after containment.

## 7. Safety limits

The targets run on a Docker network marked `internal: true`, which has no route to the Internet or the university. Ports are published only on `127.0.0.1` for the demo. The allowlist is fixed in code and holds only lab hosts, so typing a different address on the command line does not widen it. The check happens before a request is sent.

```
ALLOWED  http://127.0.0.1:8020/health  status 200
BLOCKED  https://www.ejust.edu.eg/  host 'www.ejust.edu.eg' is not in the allowlist ['localhost', 'nilecart', 'nilecart-mobile']
BLOCKED  http://169.254.169.254/latest/meta-data/  IP 169.254.169.254 is not in any allowed network
requests sent: 1
```

The third address is the cloud metadata service. The agent never contacts it directly. In the request-forgery step it asks NileCart to fetch it, and NileCart answers from a simulated table.

## 8. Limitations

- **Some flaws are simulated.** The login bypass matches known injection strings instead of querying a database. The link preview reads a fixed table instead of making a network request. The chatbot is a rule-based stand-in for a language model, so results against a real model would vary.
- **The planner orders chains. It does not invent payloads.** The payloads in the live chains are written by us.
- **Partly tested against an unseen variant.** When NileCart is reseeded with new user IDs, order IDs, canary values and mobile users, the API, workflow-bypass and insecure-output chains still succeed end to end, and the web, chatbot and mobile chains adapt up to their final cross-tenant read. The steps that still fail all need to discover an object ID that the target never lists, which is the next piece of work. The flaws are still ones we planted, and we did not measure success rates over many random targets.
- **Not built:** adaptation to a web application firewall (the stretch challenge), traffic capture with mitmproxy, and runs against OWASP Juice Shop. Juice Shop starts with the stack, but the agent does not attack it.
- **The mobile API is a surface on NileCart, not a separate app.** It has its own OpenAPI spec and is attacked over HTTP like the rest. We did not test a packaged mobile app binary or a standalone crAPI container.
- **CVSS scores** are assigned by us for each chain, not calculated by the agent.

## 9. Testing and SRS coverage

64 automated tests cover the Red agent, out of 181 for the whole project. All pass. They include refused targets, oracles that must reject weak evidence, all live chains against the real NileCart application, and the SARIF structure. GitHub Actions runs the full suite, a secret scan and a Docker build on each pull request.

The course names SRS items M01 to M12 and E01 to E08. We did not have the official list, so the codes below follow **our own mapping** in our SRS document (`docs/submission/SRS.md`). M01 and M06 to M12 are in the CNC 411 and CNC 419 reports.

| Code | Requirement in our SRS | Status and section |
|--|------|--------|
| M02 | Plan and run multi-step attack chains | Done, sections 4 and 5A. GRC priority does not change the order in the one-target demo. |
| M03 | Prove each exploit before reporting it | Done, section 5C |
| M04 | Export findings as JSON and SARIF 2.1.0 | Done, section 5D |
| M05 | Fixed target allowlist and isolated lab | Done, section 7 |
| E01 | Chain across two domains on an unseen target | Partly done, sections 4.2 and 8 |
| E02 | Adapt to a web application firewall | Not built, section 8 |

## 10. Architecture decision records

### ADR 1. Run everything in Docker, without EVE-NG

**Context.** The course notice allows EVE-NG only for the CNC 411 lab. The team works on laptops. **Decision.** All targets, agents and services run from one `docker-compose.yml` (repository ADR-0001). **Consequences.** One command starts the lab and CI can build it. The target network has no route out. Real network appliances are not part of the tests.

### ADR 2. Make the model replaceable, with an offline fallback

**Context.** We have no GPU and only a free API key, and the demo must survive an API outage. **Decision.** Every model call goes through one small interface chosen in `.env`. If there is no key, or the call fails, the agent uses its built-in order (repository ADR-0002). **Consequences.** The provider can change without code changes, and the demo works offline. The offline order does not adapt to the target. ADR-0002 also planned a local model for the chatbot target. We replaced it with a rule-based stand-in so that results repeat.

### ADR 3. The model plans, an oracle decides

**Context.** Language models report vulnerabilities that do not exist. **Decision.** The model only orders the chains. A step counts only when a fixed oracle observes its effect, and only verified findings reach GRC. **Consequences.** A wrong model answer can waste time but cannot create a finding. Each new attack type needs its own oracle, so coverage grows more slowly.

### ADR 4. Fix the target allowlist in code

**Context.** An early version built the allowlist from the address typed on the command line, so a typing mistake could have widened the scope. **Decision.** The list of lab hosts is a constant, checked inside the agent before each request is sent. **Consequences.** No argument, model answer or GRC record can add a target. Adding a real lab host needs a reviewed code change.

## 11. AI FinOps metrics

The agent makes **one model call per run**, to order the chains. The chains and oracles use no model. We did not log token usage from the provider, so the figures for the model are **estimates, not measurements**.

| Planner call, per run | Expected (estimate) | Ceiling (output cap) | Offline mode (measured) |
|-----|---------|------|------|
| Input tokens | about 210 | about 210 | 0 |
| Output tokens | about 370 (70 visible, 300 assumed reasoning) | 2,048 | 0 |
| Cost at list price | about 0.0003 USD | about 0.0015 USD | 0 |
| Latency of the call | about 1 to 4 s | about 5 s | under 0.1 ms |

On Groq's free plan the amount actually paid is zero. With Blue's triage call the whole loop makes two calls, about 1,560 tokens and 0.0008 USD, or about 0.80 USD per 1,000 runs. The free limit of 100 requests per day allows about 50 full runs.

**Measured without a model.** Over 10 offline runs of the full loop in our container, the median time was 0.19 s and all 60 chains were verified. With a key, the client also leaves 6.5 s between calls to respect the limit of 10 requests per minute. That wait, not the attack, takes most of the time of a keyed run.

**Basis of the estimates.** *Input tokens*: the exact prompts of our run on 25 December 2026, counted offline with the `o200k_base` tokenizer, plus about 75 tokens of chat template. *Output tokens*: the visible answer of the keyed run in section 6, plus an **assumed 300 hidden reasoning tokens**. *Ceiling*: the 2,048-token output cap in `llm.py`. *Prices*: Groq's list prices on 25 December 2026, 0.33 USD per million input tokens and 0.71 USD per million output tokens. *Latency*: a published speed of about 500 tokens per second and independent measurements of 1 to 4 seconds to the first answer token. Sources: [Groq model page](https://console.groq.com/docs/model/openai/gpt-oss-120b), [Groq rate limits](https://console.groq.com/docs/rate-limits), [Artificial Analysis](https://artificialanalysis.ai/providers/groq).

## 12. Deployment and user guide

Requirements: Docker Desktop, and Python 3.12 with `pip install -r red/requirements.txt -r blue/requirements.txt`.

```bash
cp .env.example .env                       # optional: set LLM_API_KEY for the planner
docker compose up -d --build               # NileCart on 8020, GRC on 8019
python scripts/demo_live.py                # Windows: scripts\demo.ps1 live
PYTHONPATH=red/app python -m triad_red.live_chain http://127.0.0.1:8020    # one chain, prints JSON
python -m pytest red -q
```

Then open `http://127.0.0.1:8019/dashboard`. GRC keeps events in memory, so run `docker compose restart grc-api` before repeating the demo.

| Setting in `.env` | Meaning |
|---|---|
| `LLM_PROVIDER` | `groq`, `openai`, `anthropic`, `ollama`, or empty for offline |
| `LLM_MODEL`, `LLM_API_KEY` | Model name and key. The key is never committed or printed. |
| `LLM_MAX_TOKENS` | Limit on each answer |

## 13. Division of work

Ownership follows our signed team contract of 25 November 2026. Every member must be able to explain the whole project.

| Member | Responsibility in CNC 418 |
|---|---|
| Zeyad Mahmoud Elhadad (lead) | Agent orchestration, attack chains, verification oracles, JSON and SARIF reporting |
| Khaled Hassan Ezz | API contracts, exercise-run correlation, Docker setup, CI |
| Habiba Mahmoud Shehata | Second reviewer of the verification oracles, submission |
| Raneen Mohamed | GRC risk engine and dashboard that consume the findings |
| Roqaia Ashraf Shehab | Second reviewer of the chatbot and prompt-injection attacks |

**Use of AI assistants.** An AI coding assistant (Claude Code) was used to write code, tests and drafts of this report.
