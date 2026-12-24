# CNC 411 — Fundamentals of Cybersecurity
## Vendor-Agnostic AI-Augmented Blue Team & Automated Defense Pipeline

**Project:** TRIAD — An Integrated AI-Driven Red–Blue–GRC Cybersecurity Platform
**Course:** CNC 411 · Section 2 · **Instructor:** Dr. Muhammad Hataba · E-JUST

**Team**

| Name | Student ID | Role on this module |
|---|---|---|
| Habiba Mahmoud Shehata | 320230107 | **Lead** — telemetry normalization, ML detection, XAI, evaluation |
| Zeyad Mahmoud Elhadad | 320230091 | Secondary reviewer — detection rules |
| Khaled Hassan Ezz | 320230103 | SOAR adapters, lab, containment |
| Raneen Mohamed | 320230121 | SOAR & KPI export |
| Roqaia Ashraf Shehab | 320230125 | — |

> **Draft note (remove before submission).** First draft from the working codebase. `[SCREENSHOT: …]`
> = paste a capture; `[TEAM: …]` = confirm/complete. Target 8–10 pages after screenshots.

---

## 1. Overview & Objective

Enterprise networks mix vendors and operating systems, and AI detectors that emit a bare confidence
score cannot justify disruptive containment. We built a **vendor-agnostic pipeline** that normalises
heterogeneous telemetry into one schema, detects multi-stage attacks with a hybrid rules + ML engine,
**attaches an evidence-backed explanation to every decision**, evaluates itself with a confusion
matrix, and contains threats through vendor-neutral SOAR playbooks with human-in-the-loop guardrails.

The pipeline ingests asset criticality from GRC (CNC 419), correlates tagged Red Team traffic
(CNC 418) and publishes incident KPIs (MTTD/MTTC/MTTR) back to GRC.

## 2. No EVE-NG — the Docker lab (ADR-0001)

The instructor's 2026-12-14 notice says EVE-NG *may* be used only as the CNC 411 network/victim lab
and requires everything else reproducible via `docker-compose`; the SRS/handout never mentions
EVE-NG, requires a `docker-compose.yml`, allows "Fortinet, Cisco, **or open-source firewalls/IDS**"
as log sources, and asks us to **simulate** the attacks. We therefore chose **not to use EVE-NG**
(final team decision, 2026-12-24) and provide all required telemetry sources in Docker. We state
plainly: the FortiGate/Cisco perimeter and the Windows side are **simulated** — format-accurate log
emitters and a Samba AD domain controller, not physical appliances or a Windows Server VM.

| Source | How |
|---|---|
| Linux endpoints | Containers producing auth.log, syslog and auditd-style events |
| Active Directory | Samba AD domain controller — real Kerberos, so Kerberoasting and password spraying leave genuine logs |
| Windows events | Parser for Security events (4624/4625/4769/4720…), fed by replayed EVTX samples and generated events |
| FortiGate / Cisco | Emulator emitting FortiGate- and Cisco ASA-format logs and exposing a FortiOS-style REST API and a Cisco-style CLI |
| Enforcement | nftables / Suricata container (the spec allows "open-source firewalls/IDS") |

The vendor appliances are **emulated**; because the parsers and SOAR adapters target the real log and
API formats, pointing them at physical devices is a configuration change, not a rewrite.
`[TEAM: state this openly in the demo too.]`

## 3. Architecture

Modules (`blue/app/triad_blue/`): `schema.py` (unified event) · `parsers.py` (FortiGate, Cisco ASA,
Windows, Linux → unified event) · `detect.py` (hybrid detection + explanations) · `evaluate.py`
(confusion matrix) · `dataset.py` (labeled dataset) · `soar.py` (vendor-neutral containment).

`[SCREENSHOT: architecture / topology diagram]`

## 4. Answers to the Architectural Questions (Section 4)

### A. Vendor-agnostic telemetry & normalization
- **Unified schema.** Every parser emits the same `Event` (ts, source_type, category, action,
  src/dst, user, host, outcome, raw, plus GRC enrichment). Detection never sees the vendor.
- **High-signal artifacts.** Windows 4769 (Kerberos TGS, Kerberoasting), 4625/4624 (logon
  failure/success), Linux `auth.log` failures and `sudo`, firewall deny/accept, DNS query names.
- **Endpoint coverage.** `[TEAM: describe the auditd/Sysmon-style config you run in the lab.]`

### B. AI/ML detection & analyst augmentation
- **ML vs rules.** Deterministic rules for signatures with clear semantics (password spray =
  one source → many distinct users, mostly failures; Kerberoasting = burst of RC4 TGS). A
  statistical anomaly detector for behavioural signals (subdomain-entropy for DNS tunnelling). This
  split is implemented in `detect.py`.
- **Dataset curation.** `dataset.py` generates a balanced, reproducible (seeded) set of benign vs
  malicious windows to train/validate and compute the confusion matrix.
- **LLM/RAG triage.** `[TEAM: once wired, show alerts mapped to ATT&CK IDs and a generated,
  explained incident summary. The detection already emits the ATT&CK technique id per alert.]`
- **FP / self-DoS control.** The threshold is chosen to keep the false-positive rate under a cap, so
  recall is not bought with a self-inflicted denial of service (`evaluate.best_threshold(max_fpr=…)`).

### C. Modular orchestration & multi-vendor containment (SOAR)
- **Vendor-neutral abstraction.** One decision ("block_ip", "isolate_host", "disable_account")
  dispatches to the right adapter (FortiGate REST, Cisco CLI, nftables, Samba-AD, Linux) without the
  detection logic changing (`soar.py`).
- **OS-specific containment.** A compromised AD account is disabled via `samba-tool`; a Linux host is
  isolated differently from a Windows host; a firewall adapter correctly refuses to disable an AD
  account (routed to the AD adapter instead).
- **Human-in-the-loop.** High-impact actions (isolate/disable) on protected or high-criticality
  assets require a named human sign-off, and the detection's explanation is surfaced at the approval
  moment; everything is written to an audit log.

### D. Adversarial testing & cross-course interoperability
- **Simulated techniques:** Kerberoasting (T1558.003), Password Spraying (T1110.003), SSH brute force
  (T1110.001), DNS tunnelling (T1071.004). `[TEAM: add ARP poisoning T1557.002 and a Linux priv-esc
  T1548 scenario from the lab.]`
- **Integration.** Consumes GRC asset criticality to weight severity; correlates `X-Exercise-Run-ID`
  traffic against Red PoCs; exports incidents (`incident_id`, `exercise_run_id`, `target_asset`,
  `mitre_technique_id`, `mttd_sec`, `mttc_sec`, `mttr_sec`, `containment_action`, `residual_status`)
  to GRC.

## 5. Explainability & Measurable Detection Performance (Section 3) — mandatory

**Explainability.** Every alert carries an `explanation` object: a summary, a list of evidence items
(source + detail), the top contributing features, and the rule ids. Confidence is a **separate**
field — a bare score is never treated as an explanation. Response decisions are logged with the
approver and reason.

**Confusion matrix (mandatory experimental result).** We evaluate on a balanced labeled dataset of
300 windows (`dataset.generate(seed=1337)`), scoring each window by the detector's maximum alert
confidence, with the operating threshold chosen to maximise F1 among genuinely discriminating points
under a false-positive-rate cap. We report **two slices**, and we treat the harder one as the headline
result — a perfect score on self-generated data is not a credible claim.

*Clean slice* — every attack trips a rule above threshold and no benign traffic does:

| Metric | Value |
|---|---|
| TP / TN / FP / FN | 153 / 147 / 0 / 0 |
| Precision / Recall | 1.00 / 1.00 |
| F1 / Accuracy | 1.00 / 1.00 |
| False-positive rate | 0.00 |

*Hard slice* — the same generator with **evasive, below-threshold attacks** (low-and-slow password
spray, light kerberoasting) and **attack-shaped benign traffic** (helpdesk password-reset storms,
CDN long-label DNS) mixed in. This is the result we defend:

| Metric | Value |
|---|---|
| TP / TN / FP / FN | 98 / 100 / 52 / 50 |
| Precision / Recall | 0.65 / 0.66 |
| F1 / Accuracy | 0.66 / 0.66 |
| False-positive rate | 0.34 (at the max-F1 operating point) |

The threshold sweep shows the trade-off explicitly: raising the threshold from 0.6 to 0.8 cuts the
false-positive rate from 0.34 to 0.20 but drops recall from 0.66 to 0.49 — the sensitivity-vs-false-
alarm tension the rubric asks us to confront. The gap between the clean and hard slices is precisely
the detector's blind spot: rule-based signatures cannot, on confidence alone, separate a helpdesk
reset storm from a password spray, nor catch an attack deliberately kept under the rule's count.
Both slices are reproducible from `blue/datasets/evaluation_report.json` (regenerate with the eval
script; `seed=1337`).

`[SCREENSHOT: paste the confusion-matrix output and the threshold-sweep table from a run of the eval script]`

**Sensitivity vs false alarms / concept drift.** The drift experiment (`drift.py`) feeds the detector
modified attack variants it was not tuned on; rather than silently misclassifying, those variants are
flagged low-confidence or the detector fails safe (holds containment for human review). This is the
operational mitigation for the hard-slice false negatives above.

## 6. Guardrails (Section 6)

All simulation, ingestion and containment run on the isolated Docker network; containment rules are
never bridged to the university network; a protected-asset list and the human-in-the-loop gate stop
the pipeline disrupting legitimate users or critical services.

## 7. Evaluation & Testing

16 unit tests: the four parsers, each detector (with negative cases, e.g. one user's repeated
failures are **not** flagged as spraying, and normal domains do **not** trigger the DNS-tunnel
anomaly), the confusion-matrix maths, FPR-capped threshold selection, SOAR routing, and the approval
gate. `[SCREENSHOT: pytest run.]`

## 8. Deployment & User Guide
```bash
cp .env.example .env && docker compose --profile lab up --build
python -m pytest blue -q
```
`[TEAM: expand with the lab bring-up and attack-replay commands.]`

## 9. Division of Work
The Blue pipeline is led by Habiba. Each member can explain and defend their part in the oral examination.

| Member | ID | CNC 411 contribution |
|---|---|---|
| **Habiba Mahmoud Shehata** (lead) | 320230107 | Detection engine and explainable alerts, telemetry parsers, the ML detector (scikit-learn IsolationForest + RandomForest) with SHAP feature attributions, the labeled dataset and confusion-matrix evaluation (clean + hard slices), concept-drift handling; submission owner. |
| Khaled Hassan Ezz | 320230103 | Vendor-neutral SOAR adapters and human-in-the-loop containment, the isolated-network safety boundary, exercise-run correlation. |
| Zeyad Mahmoud Elhadad | 320230091 | Review of detections against the Red PoCs (what each attack should trigger); web-exploitation detector. |
| Raneen Mohamed | 320230121 | Asset-criticality weighting of alert severity; MTTD/MTTC/MTTR export to GRC. |
| Roqaia Ashraf Shehab | 320230125 | ATT&CK technique mapping of alerts; dataset curation review. |

`[TEAM: adjust the per-member wording to match your actual task-board split before submitting.]`

## Appendix — Requirement traceability
See `docs/requirements-traceability.md` (IDs B-*).
