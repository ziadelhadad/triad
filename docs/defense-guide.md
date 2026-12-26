# Cyber Pulse — Oral defense study guide

For the live defense (15-minute demo + 30-minute Q&A with chaos tests, **no AI in the room**). Every
member must be able to explain and defend their own part from memory. Rehearse the demo end-to-end at
least twice on the machine you will present from.

---

## Part 1 — The 15-minute demo (run order)

Tell one story: **GRC sets the stakes → Red proves a real exploit → Blue detects and contains it →
GRC shows the risk move**. Keep a terminal and the `/dashboard` page open side by side.

**Before the room:** `docker compose up -d --build` and confirm health; have a second terminal ready.
On Windows use `powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 up` first.
GRC keeps events in memory, so run `docker compose restart grc-api` before **every** rehearsal and
before the real demo. Otherwise the dashboard still holds the last run and will not move to Critical.

| Time | Step | What you run | What you say |
|---|---|---|---|
| 0–2 min | **Context (GRC)** | Open `/dashboard`; `curl .../api/v1/assets/profile` | "NileCart is our synthetic enterprise. GRC publishes asset criticality — the web shop we attack is tier-1. That criticality drives what Red prioritises and how Blue weights alerts." |
| 2–6 min | **Attack (Red)** | `scripts\demo.ps1 live` (or `python scripts/demo_live.py`) | "The agent runs six real chains against the live app — web (XSS→SQLi→BOLA→negative-quantity), API (SSRF→privilege escalation→CORS→clickjacking), checkout workflow bypass, chatbot prompt injection, insecure LLM output→XSS, and the mobile API (alg=none token→BOLA). Each step is confirmed by a deterministic **oracle** — the planner (Groq with a key, offline otherwise) only orders the chains, it never decides success." When it pauses for an approver, refresh `/dashboard`: the web shop is now Critical. |
| 6–9 min | **Detect (Blue)** | the same command prints Blue's alerts; then `scripts\demo.ps1 lab` in the second terminal | "Blue ingested NileCart's log, correlated the attack by `exercise_run_id`, and raised a critical T1190. Here are the three lab scenarios — spray→Kerberoast, ARP+DNS tunnel, SSH→sudo→cron — each alert says why it fired." (These are rule and anomaly alerts; SHAP belongs to the ML detector, see `ml_evaluation_report.json`.) |
| 9–12 min | **Contain (Blue SOAR)** | type the approver's name at the `live` prompt | "The web shop is protected, so nothing is contained until a named person approves. Containment is emulated: this is the exact command we would send. One containment intent dispatches to the right vendor adapter — FortiGate, Cisco, nftables, Samba AD — and a human approves anything touching a tier-1/2 asset." |
| 12–15 min | **Close loop (GRC)** | refresh `/dashboard`; show risk register and incident | "The verified finding pushed the web-shop risk to Critical; the approved containment drops the residual. GRC recomputed it live, and the AAR line in the terminal carries the GDPR 72-hour deadline." |

If a live run fails, fall back to `scripts\demo.ps1 lab` (pure Python, no Docker) and the committed
`evaluation_report.json` / `ml_evaluation_report.json` — never stall in silence.

---

## Part 2 — Likely questions, per member

### Zeyad (CNC 418 Red lead — orchestration, oracles, reporting)
- **"How do you know a finding is real and not hallucinated?"** Every finding is marked verified only
  when a deterministic oracle returns true: browser callback for XSS (the live demo uses a simpler
  response match on an unescaped marker), boolean+time inference for SQLi,
  OOB hit for SSRF, canary+token for secret leaks, before/after state diff for business-logic abuse.
  The LLM plans; it never judges success. Negative tests prove the oracles reject unprovable attempts.
- **"What stops the agent attacking something it shouldn't?"** A hard-coded allowlist checked in-process
  *before* any request leaves; off-allowlist requests raise `TargetNotAllowed` and are never sent — we
  test that the cloud-metadata IP `169.254.169.254` is blocked.
- **"Explain the LLM attack chain."** Indirect prompt injection via a planted product review → the
  chatbot leaks its system prompt and a service token (canary oracle confirms) → we replay the token to
  an internal endpoint → BOLA on another user's order. A benign question leaks nothing (regression test).
- **"What else does the agent cover?"** Two more live chains: *insecure LLM output* (the bot echoes a
  planted review the storefront renders as HTML, LLM02/CWE-79), and the *mobile API* (its own OpenAPI
  spec → it accepts a self-minted `alg=none` token, CWE-287 → BOLA on another user, CWE-639).
- **"Does it work against an unseen target?"** Partly: `test_heldout_variant.py` reseeds NileCart with
  new IDs and canaries; the API, workflow and insecure-output chains still succeed end to end and the
  rest adapt up to their final cross-tenant read, which needs object-id discovery — our stated next step.
- **"Why SARIF?"** It's a standard; the multi-step chain is a `codeFlow`, so Blue and GRC consume one
  schema and the chain is replayable.

### Habiba (CNC 411 Blue lead — detection, ML, XAI, evaluation; team leader)
- **"ML or rules — why both?"** Rules are precise and explainable for known techniques but miss
  low-and-slow attacks and over-fire on look-alike benign traffic. The ML detector (IsolationForest +
  RandomForest) catches what rules miss; the hybrid, human-gated operating point keeps the false-
  positive rate at zero on our set. Each ML decision carries a SHAP attribution.
- **"Your confusion matrix is 1.0 — isn't that fake?"** On the *clean* synthetic slice, yes, which is
  why we don't claim it. We built a **hard** slice with evasive below-threshold attacks and attack-
  shaped benign traffic; there we report ~P0.65/R0.66/FPR0.34 and show the threshold sweep trade-off.
- **"Why does false-positive rate matter so much?"** Auto-containment on a false positive is self-
  inflicted denial of service, so we cap FPR, require human approval for high-impact actions, and fail
  safe on drift (hold for review rather than guess).
- **"What's your detector's blind spot?"** An attacker deliberately under the rule counts; that's the
  hard-slice false negatives, mitigated by the ML model and drift handling, and we state it openly.

### Khaled (Integration & lab lead — API contracts, event store, lab, SOAR, CI)
- **"Why no EVE-NG / are the appliances real?"** Dr. Hataba's notice allows EVE-NG only, not requires
  it; the handout wants `docker-compose`, allows open-source firewalls/IDS, and says *simulate*. So the
  FortiGate/Cisco perimeter and Windows side are **simulated** — format-accurate log emitters + a Samba
  AD domain controller. The parsers/SOAR adapters target the real FortiOS REST / Cisco CLI formats, so
  pointing them at physical gear is configuration, not a rewrite. (ADR-0001.)
- **"How is the integration safe from double-counting / bad data?"** The shared event store validates
  every payload against the frozen schema, is idempotent on `event_id`, orders events, and records
  provenance; a malformed payload is rejected at the boundary.
- **"How does vendor-neutral containment work?"** One intent ("block IP", "isolate host", "disable
  account") dispatches to the correct adapter; detection logic never changes when the vendor does.
- **"What does CI check?"** Tests, a secrets scan (gitleaks), and a `docker compose` build + healthcheck.

### Raneen (GRC risk, treatment optimizer, BIA, AAR, dashboard)
- **"How is risk scored and why does it change?"** Pluggable ISO 27005 / NIST 800-30 (or OCTAVE) on one
  0–25 scale. A verified Red finding raises likelihood (more for a longer chain); a Blue containment
  lowers residual. Scores are recomputed, never hand-edited, and each change records a driver.
- **"How does the optimizer choose safeguards?"** An exact 0/1 knapsack maximising total risk reduction
  within a hard budget; what it can't afford becomes an **Accept** decision needing a named owner's
  sign-off — nothing is silently dropped.
- **"Explain your BIA maths."** RTO + WRT ≤ MTD (recovery plus work-recovery must fit the maximum
  tolerable downtime), and RPO is validated separately as the data-loss bound.
- **"What's in the AAR?"** The Blue timeline (MTTD/MTTC/MTTR), policy actions fed back to controls, and
  the GDPR 72-hour / PDPL breach-notification deadlines.
- **"Who gets paged when?"** A CSIRT escalation matrix (`/api/v1/csirt/escalation`) maps each severity
  to roles, a notification window and the next tier; a risk acceptance stays pending until a named CISO
  or Risk Owner signs off, with an audit trail.

### Roqaia (CNC 419 compliance lead — RAG, mapping, conflicts, AI governance)
- **"How do you map controls without relying on keyword matching?"** Classification is on shared
  **concept tags**, not word overlap; lexical similarity is computed but reported separately and
  explicitly not used as the basis. Every mapping carries a rationale and the clause evidence.
- **"Show a real conflict."** GDPR Art. 17 right-to-erasure vs PDPL mandated minimum retention — the
  same data can't be both deleted on request and retained; the engine flags it for a human, it doesn't
  pick a side.
- **"What happens with an unseen regulation?"** It's split into requirement units, concept-tagged and
  made retrievable on upload, then mapped against the pre-loaded frameworks immediately.
- **"What's the AI model register for?"** ISO 42001 governance of our *own* AI (Red planner, Blue ML,
  GRC mapping): purpose, synthetic-only data, autonomy boundaries (e.g. the planner may not declare an
  exploit without an oracle), human oversight, risk tier. We govern the AI we ship, not just the client.
- **"Policy hierarchy?"** Any control generates executive mandate → policy → standard → procedure, each
  tier naming an owner and tracing back to the control.

---

## Part 3 — Chaos-test / curveball questions (the whole team)

- **"Disconnect the LLM API — does it still work?"** Yes. With a key the Red planner and the Blue triage
  call Groq (`openai/gpt-oss-120b`) — confirmed live on 25 December, the model ordered the chains and
  wrote the alert triage. With no key both fall back to the deterministic `EchoLLM`. Either way the
  oracles and chain are what we defend, not model cleverness.
- **"Feed it a brand-new framework / log format."** Unseen regulation → ingested and mapped on the spot;
  a new log source needs one parser, a new firewall needs one SOAR adapter — neither touches detection.
- **"Make the detector fire a false positive."** Attack-shaped benign traffic (helpdesk reset storm,
  CDN long DNS) is exactly our hard slice; we show the FPR trade-off and the human gate that prevents
  auto-containment acting on it.
- **"Prove you didn't fake the results."** Re-run `scripts/run_lab_scenarios.py` live; regenerate the
  eval report from `seed=1337`; show the SARIF codeFlow and the oracle negative tests.
- **"What are your weaknesses?"** Simulated (not physical) appliances; the unseen-target chains adapt
  except the final cross-tenant read (object-id discovery is the next step); synthetic data; ML numbers
  are on a balanced set so we quote the hybrid gated point. Knowing these cold is itself a defense.
- **"Who wrote this part?"** Each member answers for their own section (see Part 2) — the examiner will
  probe whether you understand code you present.
