# Cyber Pulse — Final compliance check (proposal · handout · requirements matrix)

As of 2026-12-26, on `main` (Cyber Pulse; GitHub repo and internal code names stay `triad`). This answers three questions separately: **what has been run and seen
working**, **what is built but not yet run**, and **what is still missing**. Docker-only lab, no
EVE-NG (final team decision; see ADR-0001). Target enterprise: NileCart (synthetic).

Matrix status: **143 DONE · 14 WIP · 14 TODO · 1 STRETCH** (`docs/requirements-traceability.md`); 226 tests pass.

---

## A. Run and seen working (in this environment)

Verified here by running the code / tests. No GPU, no Docker daemon in this cloud box, so these were
run as Python (ASGI TestClient + pytest), not via `docker compose`.

| Area | Evidence |
|---|---|
| **Full test suite** | **226 tests pass** across red/blue/grc/integration (`pytest -q`). |
| **Red — live web chain** | Chain against a running NileCart (XSS → session hijack → BOLA → negative-qty checkout); all 4 stages oracle-**verified** end-to-end. |
| **Red — LLM/prompt-injection chain (C1)** | Indirect injection via a poisoned product review → system-prompt + service-token extraction (canary oracle) → authenticated `/internal/v1/debug` → BOLA. All stages verified in `red/tests/test_llm_chain.py`; benign chat does **not** leak (regression test). |
| **Blue — ML detector** | scikit-learn IsolationForest + RandomForest with SHAP attributions; confusion-matrix eval (`blue/datasets/build_ml_report.py` → `ml_evaluation_report.json`): ML-only P1.00/R0.92/F1 0.96/FPR0.00, hybrid P1.00/R0.73/FPR0.00, rules-only P0.72/R0.63 (thresholds chosen on the test half, see `docs/DEFENSE_QA.md`). |
| **Blue — honest eval** | Hard dataset slice (evasive low-and-slow attacks = FN, noisy benign = FP); `best_threshold` never picks a degenerate flag-all/none point. Headline on the hard slice is a realistic ~P0.65/R0.66/FPR0.34 with a real sweep trade-off. |
| **Blue — lab scenarios** | All three detected from real parsers on generated vendor-format telemetry: S1 ARP spoof (T1557.002) + DNS tunnel (T1071.004); S2 password spray (T1110.003) + Kerberoasting (T1558.003); S3 SSH brute → sudo privesc (T1548.003) + cron persistence (T1053.003). `blue/tests/test_lab_scenarios.py`. |
| **GRC — purple loop** | GRC→Red→Blue→GRC: risk rises 10→20 (Critical) on a verified finding, drops to Low after containment, AAR emitted. |
| **GRC — governance gaps** | Policy-hierarchy (4 traceable tiers), AI-model register (ISO 42001), SLA audit (flags vague terms) — all via endpoints + tests. |
| **LLM plumbing** | Groq (`openai/gpt-oss-120b`) wired as default with client-side throttle; offline `EchoLLM` fallback runs with no key, so agent + CI never block. |
| **Compose config** | `docker compose --env-file .env.example config -q` validates with all services + `llm`/`glue`/`lab` profiles. |

---

## B. Built but not yet run (needs the team's machine with Docker)

Code and compose are in the repo and CI builds the images; these have **not** been exercised against
live containers here because this environment has no Docker daemon. They are what the team runs on a
laptop to capture demo evidence.

- **`docker compose up`** bringing up NileCart + Red + Blue + GRC together (CI builds + healthchecks
  the three services; a full multi-service live run on a laptop is still to be done).
- **The `lab` profile**: Samba AD domain controller (`instantlinux/samba-dc`), the Linux host, and
  the telemetry generator producing FortiGate/Cisco/Windows/Linux logs. The parsers and detectors
  are tested on this generator's output already (section A), but not yet against the **live** Samba
  container emitting real Kerberos logs.
- **Live Groq planner**: the agent runs offline today; adding a Groq key (section below) makes the
  planner call a real model. Needs the key in `.env`.
- **SOAR containment against the firewall emulator / Samba** (`samba-tool` disable, nftables block):
  adapters exist and are unit-tested; executing them against live lab services is a laptop run.
- **n8n glue workflows** (`glue` profile): containment-approval + breach-notification exports.

---

## C. Still missing / human-only (cannot be done from here)

- **The three demo videos** (3–5 min each: Red attack, Blue detect/triage/contain, GRC loop).
- **The live oral defense** (Dec 28; chaos tests, no AI in the room).
- **Real screenshots** for the `[SCREENSHOT]` placeholders in the three reports (need a Docker run).
- **A few deliberately-out-of-scope breadth items** kept honest as `TODO`: insecure-LLM-output→XSS
  (R-LLM-04), a separate crAPI-style API target, and some SSRF/CORS/clickjacking oracles that exist
  in code but have no demonstrated finding.
- **Final submission by the leader** (Habiba) — only she submits.

---

## Compliance notes vs the handout (no contradictions found)

- Handout requires each project to ship `Dockerfile/docker-compose.yml` — **met**.
- Handout: simulations "must run strictly within isolated virtual networks or Dockerized lab
  environments" — **met** (compose `internal` network, `internal: true`).
- Handout names log sources as "Fortinet, Cisco, **or open-source firewalls/IDS**" and says to
  **simulate** attacks — so simulated/emulated perimeter + AD telemetry is explicitly in scope.
- One residual, stated openly in ADR-0001 and the Blue report: the FortiGate/Cisco perimeter and the
  Windows side are **simulated** (format-accurate emitters + Samba AD), not physical appliances or a
  Windows Server VM. The parsers/SOAR adapters target the documented FortiOS REST / Cisco CLI
  formats, so pointing them at real devices is a configuration change, not a rewrite.
