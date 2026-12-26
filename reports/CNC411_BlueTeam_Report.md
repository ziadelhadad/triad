# Cyber Pulse Blue Team Pipeline

::: {.sub}
Vendor-neutral, AI-assisted detection and response for the NileCart lab
:::

::: {.meta}
**CNC 411, Fundamentals of Cybersecurity**, Section 2, Fall 2026 · Instructor: Dr. Muhammad Hataba\
Egypt-Japan University of Science and Technology (E-JUST)
:::

| Team member | Student ID | Area in this project |
|---|---|---|
| Habiba Mahmoud Shehata | 320230107 | CNC 411 lead, team leader |
| Khaled Hassan Ezz | 320230103 | Lab, SOAR vendor adapters, event store |
| Zeyad Mahmoud Elhadad | 320230091 | Reviewer of the detection rules and ML |
| Raneen Mohamed | 320230121 | Reviewer of SOAR and KPI export |
| Roqaia Ashraf Shehab | 320230125 | CNC 419 lead, which uses the incident records |

## 1. Overview

Company networks mix vendors and operating systems, and an AI detector that returns only a score cannot justify blocking a user. Our pipeline turns logs from different sources into one event format, detects attacks with rules and machine learning, explains every alert, and prepares a containment action that a person must approve when the asset is critical.

Three results matter most:

- All three multi-stage lab scenarios (network, Windows/Active Directory and Linux) raise the expected alerts.
- On a deliberately hard labeled dataset, rules alone reach an F1-score of 0.67. The ML detector reaches 0.96, with an important caution explained in section 5.3.
- In the joint exercise, Blue detected eight attack classes in the shop's real access log. After a human approved the containment, GRC lowered the shop's risk from 25 to 2.5.

The lab is simulated in Docker, and containment commands are generated but not executed. Section 8 explains what that means for these results.

## 2. System architecture

![Figure 1. How the three course projects connect. This report covers the blue box.](img/architecture.png){width=84%}

Data flows in one direction: vendor log, parser, unified event, detector, explained alert, containment decision, human approval, incident record for GRC. The code is in `blue/app/triad_blue/`.

| Module | What it does |
|---|---|
| `parsers.py`, `schema.py` | Seven parsers that produce one `Event` format |
| `detect.py` | Six rules and one statistical anomaly check, each with an explanation |
| `ml.py` | Isolation Forest and Random Forest over 12 features, with SHAP attributions |
| `dataset.py`, `evaluate.py` | Labeled dataset, confusion matrix and threshold sweep |
| `triage.py` | Priority, summary and next step for the analyst, from a language model or a fixed rule |
| `drift.py` | Modified attacks that the detector was not tuned for |
| `soar.py` | One containment decision, five vendor adapters, approval gate and audit log |

**Workflow across the three courses.** Red tags its traffic with `X-Exercise-Run-ID`, and NileCart writes that tag to its access log. The demo uses the tag only to pick the log lines of the current run. **The detector does not use it.** With the tag removed or wrong, the same log gives the same alert, and the tag is not one of the 12 ML features (`scripts/panel_checks.py no-run-id`). Blue reads the asset's criticality tier and protection flag from GRC before it acts, then sends the incident and its timings back.

## 3. Tools and lab

| Part | Choice |
|---|---|
| Language and API | Python 3.12, FastAPI |
| Machine learning | scikit-learn (Isolation Forest, Random Forest), SHAP |
| Alert triage | Groq, `openai/gpt-oss-120b`, optional, with an offline rule |
| Log formats parsed | FortiGate, Cisco ASA, Suricata, Windows Security, Linux auth, auditd, NileCart web log |
| Lab | Docker Compose with an isolated network |

**Why Docker and not EVE-NG.** The course notice says EVE-NG *may* be used as the CNC 411 lab and requires everything else to run from `docker-compose.yml`. The team chose one reproducible Docker setup for all of it. The cost is that the FortiGate, Cisco and Windows sources are format-accurate simulations, not appliances or Windows machines. The proposal also named OpenSearch, Sysmon, Zeek and XGBoost. We replaced them with lighter parts that run on student laptops.

## 4. Answers to the design questions

### A. Telemetry and normalization

**One schema.** Each parser fills the same fields: time, source type, category, action, addresses, user, host, outcome, and the raw record as evidence. The detector never checks which vendor sent an event.

| Raw log | Unified event |
|---|---|
| `devname=FG srcip=10.50.30.9 dstip=203.0.113.9 dstport=53 action=deny` | `fortigate`, firewall, deny, 10.50.30.9 to 203.0.113.9:53 |
| `%ASA-4-106023: Deny tcp src outside:10.50.66.6/5331 dst inside:10.50.20.10/3000` | `cisco_asa`, firewall, deny, 10.50.66.6 to 10.50.20.10:3000 |
| Event 4769, `svc_sql`, `MSSQLSvc`, encryption `0x17` | `windows`, auth, kerberos_tgs, user svc_sql, host DC01 |
| `sshd[2211]: Failed password for root from 10.50.66.22` | `linux`, auth, login_failure, user root, host pay-srv |

**High-signal artifacts.** Windows events 4625 and 4624 show failed and successful logons, and 4769 shows Kerberos service tickets. On Linux we use failed SSH logins, sudo commands and changes to cron. On the network we use ARP conflicts and DNS query names.

**Endpoint cost and stealth.** We collect only these few event types instead of full process tracing, which keeps the load low. Persistence and privilege escalation on Linux are covered by two auditd records. On Windows, coverage stops at logon and Kerberos events, so registry or WMI persistence would be missed.

### B. Detection and analyst support

**Rules or ML.** Attacks with a clear signature use rules. Patterns that depend on several weak signals use statistics.

| Detector | Technique | Trigger |
|---|---|---|
| `RULE-PWSPRAY-01` | T1110.003 | One source, 5 or more accounts, 5 or more failures |
| `RULE-KERBEROAST-01` | T1558.003 | 5 or more service tickets by one user, including weak RC4 |
| `RULE-SSH-BRUTE-01` | T1110.001 | 8 or more failed SSH logins from one source |
| `RULE-ARPSPOOF-01` | T1557.002 | ARP address conflicts, with higher confidence if long DNS names follow |
| `RULE-LINPRIVESC-01` | T1548.003, T1053.003 | sudo abuse or a new cron job, critical after a brute force |
| `RULE-WEBATTACK-01` | T1190 | Web attack classes from one source, critical at 3 or more |
| `ANOM-DNS-ENTROPY-01` | T1071.004 | Random-looking subdomains, mean entropy of 3.5 bits or more over 10 or more queries |

**Dataset.** `dataset.py` generates labeled windows of benign and malicious activity across Windows and Linux. A fixed seed makes every number in section 5 repeatable.

**Triage with a language model.** `triage.py` gives the model one alert with its evidence and asks for a priority, a one-sentence summary and a next step. The model may raise the priority but never lower it below the level set by the alert's severity, so a critical alert is always P1. Without a key, or if the model fails, a fixed rule fills the same fields. Our container run in section 6 used this offline rule; with a key the model writes them, as the keyed run quoted in section 6 shows. ATT&CK technique IDs come from the detection rules, not from the model, and the triage also maps that technique to its ATT&CK tactic (for example T1190 to Initial Access), shown on the triage line in section 6.

**Avoiding self-inflicted denial of service.** The operating threshold is chosen by F1-score among points with a false-positive rate under a cap of 0.10. If no useful point meets the cap, the evaluation reports the real rate instead of hiding it. That happens for the rules in section 5.

### C. Containment

One decision such as `block_ip` is translated by an adapter for the chosen vendor. These lines come from the SOAR module:

```
disable_account samba_ad   pending_approval high-impact action on protected/critical asset awaits human sign-off
disable_account samba_ad   executed         samba-tool user disable svc_sql
disable_account fortigate  skipped          firewall cannot disable AD account
block_ip        fortigate  executed         POST /api/v2/cmdb/firewall/address {name:block_10.50.66.22}; policy deny
block_ip        cisco_asa  executed         configure terminal; access-list OUT deny ip host 10.50.66.22 any
block_ip        nftables   executed         nft add rule inet filter input ip saddr 10.50.66.22 drop
isolate_host    linux_host executed         nmcli networking off on app-03
```

Here `executed` means that the decision passed the policy gate and the vendor command was produced. **The command is not sent to a device.**

**Different systems, different actions.** An Active Directory account is disabled through the domain controller. A Linux host is isolated on the host itself. A firewall refuses an account action.

**Human approval.** Any action on an asset that GRC marks as protected needs a named approver. So does isolating a host or disabling an account on a tier 1 or tier 2 asset. A low-impact block on a tier 3 or 4 asset runs without approval. Every decision goes to an audit log with the time, target, approver, command and the explanation the approver saw.

### D. Attack simulation and integration

Scenario events are generated in vendor formats and pass through the same parsers as any other log. This is the output of `scripts/run_lab_scenarios.py`:

``` {.long}
== exercise_run_id: EXR-LAB-DEMO ==

S1 — Network: ARP poisoning + DNS tunnelling
  ingested 21 normalized events
  ALERT ANOM-DNS-ENTROPY-01 [high] T1071.004 conf=0.79: 10.50.30.9: mean subdomain entropy 3.57 bits over 14 queries
  ALERT RULE-ARPSPOOF-01 [high] T1557.002 conf=0.9: ARP MAC conflicts from 10.50.66.20 followed by long-label DNS (likely MITM + exfil)

S2 — Windows/AD: password spraying -> Kerberoasting
  ingested 19 normalized events
  ALERT RULE-PWSPRAY-01 [high] T1110.003 conf=0.83: 10.50.66.21 attempted 11 distinct accounts with 10 failures
  ALERT RULE-KERBEROAST-01 [high] T1558.003 conf=0.95: svc_sql requested 8 service tickets, 8 with RC4 (0x17)

S3 — Linux: SSH brute force -> sudo abuse -> cron persistence
  ingested 17 normalized events
  ALERT RULE-SSH-BRUTE-01 [medium] T1110.001 conf=0.78: 10.50.66.22 had 14 failed SSH logins
  ALERT RULE-LINPRIVESC-01 [critical] T1053.003 conf=0.95: sudo misconfiguration abuse; cron persistence following SSH brute force

All three scenarios detected.
```

This is the incident record that GRC received in a joint run on 26 December 2026. The evidence list is shortened to two of eight entries. If nobody approves, the incident stays `open` and GRC does not lower the risk.

```
{"incident_id": "INC-8E2113A9191C", "exercise_run_id": "EXR-20261226-CP01",
 "target_asset": "AST-WEB-SHOP", "mitre_technique_id": "T1190", "related_finding_ids": ["FND-1A06C9950E0C"],
 "mttd_sec": 0.1, "mttc_sec": 0.1, "mttr_sec": null, "containment_action": "block_ip",
 "containment_vendor": "fortigate", "approved_by": "SOC analyst (test run)",
 "residual_status": "contained", "confidence": 0.97, "assurance": "human_approved",
 "detected_at": "2026-12-26T21:02:24.398162Z", "explanation": {
  "summary": "127.0.0.1 exercised 8 distinct web attack classes against nilecart (run EXR-20261226-CP01)",
  "evidence": [
   {"source": "web access log", "detail": "SQL-injection auth bypass (CWE-89) on /api/login",
    "event_ref": "login_ok sqli_bypass"},
   {"source": "web access log", "event_ref": "ssrf_internal_hit",
    "detail": "Server-side request forgery to an internal service (CWE-918) on /api/link-preview"}],
  "top_features": [{"feature": "distinct_attack_classes", "contribution": 0.6},
                   {"feature": "request_volume", "contribution": 0.4}],
  "rule_ids": ["RULE-WEBATTACK-01"]}}
```

## 5. Explainability and measured performance

### 5.1 Explanations

Each alert stores a summary, a list of evidence, the features that drove it and the rule name. Confidence is a separate field. Figure 2 shows the alert from the joint exercise.

![Figure 2. The incident in the Cyber Pulse console. Each evidence line names the weakness and the path. Captured from run EXR-20261225-RPT1.](img/blue-incident.png){width=72%}

For rules, the feature weights are fixed values that we set. For the ML detector they are calculated per window with SHAP. This example is a slow password spray with four accounts, which the rule misses because it needs five:

```
malicious=True  confidence=1.0  method=shap
n_dns=0.0            +0.1139
mean_dns_len=0.0     +0.0861
distinct_users=4.0   +0.0693
max_dns_entropy=0.0  +0.0602
```

### 5.2 Confusion matrix for the rules

We evaluated 300 labeled windows twice. The *clean* set has obvious attacks and quiet benign traffic. The *hard* set adds slow attacks that stay under the rule limits, and benign traffic that looks like an attack, such as many new employees mistyping passwords or long names from a content network.

| Set | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | False-positive rate |
|---|---|---|---|---|---|---|---|---|---|
| Clean | 153 | 147 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 | 0.00 |
| **Hard** | 98 | 100 | 52 | 50 | 0.65 | 0.66 | 0.66 | 0.66 | 0.34 |

The clean result only shows that the rules do what they were written to do. The hard result is the one we stand behind. Raising the threshold trades missed attacks for fewer false alarms:

| Threshold (hard set) | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|
| 0.6 | 0.65 | 0.66 | 0.66 | 0.34 |
| 0.7 | 0.69 | 0.60 | 0.64 | 0.27 |
| 0.8 | 0.71 | 0.49 | 0.58 | 0.20 |
| 0.9 | 0.64 | 0.37 | 0.47 | 0.20 |

No threshold on rules alone is good enough for automatic blocking. This is why critical assets need human approval.

### 5.3 Rules, ML and hybrid

We trained on half of 400 hard windows and tested on the other 200. The hybrid takes the higher of the rule score and the ML probability.

| Detector | Threshold | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | False-positive rate |
|---|---|---|---|---|---|---|---|---|---|---|
| Rules only | 0.1 | 71 | 59 | 28 | 42 | 0.72 | 0.63 | 0.67 | 0.65 | 0.32 |
| ML only | 0.4 | 104 | 87 | 0 | 9 | 1.00 | 0.92 | 0.96 | 0.96 | 0.00 |
| Hybrid, low-noise point | 1.0 | 83 | 87 | 0 | 30 | 1.00 | 0.73 | 0.85 | 0.85 | 0.00 |
| Hybrid, sensitive point | 0.7 | 111 | 66 | 21 | 2 | 0.84 | 0.98 | 0.91 | 0.89 | 0.24 |

The hybrid misses only 2 of 113 attacks at its sensitive point, but it inherits false alarms from the rules. At the low-noise point it raises no false alarms and misses 30 attacks. ML alone gives the best balance on this data.

**Caution about the ML score.** The SHAP values above show that the model relies strongly on DNS features, even for a password attack. In our generator, most normal windows contain DNS traffic and most attack windows contain none. The model has partly learned that pattern of the generator, which real traffic would not share. The nine missed attacks were ordinary password sprays that look the same as the benign password-mistake windows. The thresholds were also chosen on the test half, which makes the scores slightly optimistic. We expect lower results on real logs.

### 5.4 Modified attacks

We tested three variants that the rules were not written for.

| Variant | Result | Why it was missed |
|---|---|---|
| Password spray on 4 accounts | Not detected | The rule needs 5 accounts |
| Kerberoasting with AES tickets | Not detected | The rule looks for RC4 |
| DNS tunnel with ordinary words | Not detected | Entropy stays under 3.5 bits |

The rules miss all three. The outcome is safe in one sense: no alert means no disruptive action. It is still a missed attack. In the closed-loop exercise GRC is told that the variant got through and raises the remaining risk of the domain controller from 7.0 to 10.5. The trained ML detector does catch slow sprays of the same shape, as section 5.1 shows.

## 6. Execution evidence

This is the Blue part of the joint run on 25 December 2026. NileCart and GRC ran as local processes, and Blue read NileCart's real access log.

```
== [2/3] Blue: ingest target log + detect ==
   ingested 25 web events for EXR-20261225-RPT1
   ALERT RULE-WEBATTACK-01 [critical] T1190 conf=0.97: 127.0.0.1 exercised 8 distinct web attack classes against nilecart (run EXR-20261225-RPT1)
   AI triage (offline/offline): P1 — 127.0.0.1 exercised 8 distinct web attack classes against nilecart (run EXR-20261225-RPT1)
      ATT&CK: T1190 Exploit Public-Facing Application (Initial Access)
      recommended: Page on-call now; isolate the affected asset and preserve evidence.
== [3/3] Blue SOAR: contain with human approval, then GRC closes the loop ==
   SOAR executed via fortigate, approved by SOC analyst (test run)
   emulated command: POST /api/v2/cmdb/firewall/address {name:block_127.0.0.1}; policy deny
   GRC risk AST-WEB-SHOP after incident: residual 2.5 (Low)
   AAR INC-2A110E59157E: GDPR notification deadline 2026-12-28T17:52:43.915270Z
```

**With the Groq key set.** On a team machine with a key (run EXR-20261225-GA7K, 25 December), the triage was written by `openai/gpt-oss-120b`. The source IP is the Docker bridge address because the agent ran inside the lab network:

```
AI triage (groq/model): P1 — Critical: 172.24.0.1 executed eight distinct web-app attack classes against NileCart, including BOLA, SQLi auth bypass, SSRF, privilege escalation, and XSS.
   ATT&CK: T1190 Exploit Public-Facing Application (Initial Access)
   recommended: Block the offending IP and initiate web-application incident response.
```

The severity floor still applies, so the model could not have made this less urgent than P1.

Both timings in this run are about 0.1 seconds. They measure a script that detects right after the attack ends with the approver's name already supplied. They do not represent a human response time. No recovery step was performed, so MTTR is empty and not reported as zero.

## 7. Safety limits

The lab network is internal, and nothing in the pipeline connects to a real firewall or to the university network. GRC marks critical services as protected, and Blue cannot act on them without approval. An uncertain detection never becomes an automatic action on a critical asset.

## 8. Limitations

- **Simulated sources.** Logs for the three scenarios are generated. A Samba domain controller is defined in the lab profile, but we did not collect logs from it for these results.
- **Simulated containment.** The adapters return the vendor command. Sending it to a device still needs credentials and a client for each vendor.
- **The web detector relies on the application's log.** NileCart records what it noticed in a `note` field, for example `ssrf_internal_hit`, and the parser uses it. A production system would need its own web firewall or request inspection.
- **The ML detector is evaluated offline.** The joint demo uses the rules and the anomaly check.
- **Severity is not weighted by asset tier.** Criticality from GRC controls the approval gate, but does not change the alert's severity.
- **Alerts for a chain are grouped.** One incident covers the whole exercise run and is recorded against the web shop, so the chatbot's risk is not lowered by it.

## 9. Testing and SRS coverage

39 automated tests cover the Blue pipeline, out of 181 for the whole project. All pass. They include cases that must not raise an alert, such as one user failing to log in many times or normal domain names, and they check that evaluation data is repeatable and that each SHAP value belongs to its feature.

The course names SRS items M01 to M12 and E01 to E08. We did not have the official list, so the codes below follow **our own mapping** in our SRS document (`docs/submission/SRS.md`). The other codes are in the CNC 418 and CNC 419 reports.

| Code | Requirement in our SRS | Status and section |
|--|------|--------|
| M06 | One event format for all vendors and systems | Done with simulated sources, section 4A |
| M07 | Hybrid detection with an explanation on every alert | Done, sections 4B and 5.1. ML is evaluated offline. |
| M08 | Confusion matrix on labeled data | Done, sections 5.2 and 5.3 |
| M09 | Vendor-neutral containment with human approval | Done, commands are not sent to devices, section 4C |
| E03 | Test modified attacks (concept drift) | Done. The rules miss all three variants, section 5.4. |
| E04 | Closed-loop evasion round with GRC | Done, section 5.4 |

## 10. Architecture decision records

### ADR 1. Simulate the lab in Docker, without EVE-NG

**Context.** The course notice allows EVE-NG for this lab but does not require it, and the team works on laptops. **Decision.** Telemetry comes from format-accurate generators in Docker (repository ADR-0001). **Consequences.** Every result can be repeated with one command. Vendor behaviour beyond the log format is not tested, and containment commands are generated but not sent.

### ADR 2. Keep rules and machine learning side by side

**Context.** Rules explain themselves but miss slow attacks. ML catches those but can learn patterns of our generator. **Decision.** Rules drive the live pipeline. ML is trained and evaluated separately, and both are compared on the same hard dataset. **Consequences.** Live alerts are easy to defend. The live demo does not yet benefit from the better recall of the ML detector.

### ADR 3. Let the language model advise, with a severity floor

**Context.** A model could be wrong, unavailable, or misled by text inside a log. **Decision.** The model writes the summary and next step after a rule has raised the alert. It can raise the priority but not lower it, and a fixed rule takes over if it fails (repository ADR-0002). **Consequences.** The model cannot hide an incident, and triage works offline. An analyst must still judge its wording.

### ADR 4. Require a person for high-impact containment

**Context.** The rules have a false-positive rate of 0.34 on the hard set, so automatic blocking could take down our own services. **Decision.** Any action on a protected asset, and isolating a host or disabling an account on a tier 1 or 2 asset, waits for a named approver. **Consequences.** A false alarm cannot stop a critical service. Real attacks wait for the person too.

## 11. AI FinOps metrics

The pipeline makes **one language-model call per run**, to triage the first alert. Detection and ML run locally. Provider token usage was not logged, so its figures are **estimates, not measurements**.

| Triage call, per run | Expected (estimate) | Ceiling (output cap) | Offline rule (measured) |
|-----|---------|------|------|
| Input tokens | about 610 | about 610 | 0 |
| Output tokens | about 365 (65 visible, 300 assumed reasoning) | 2,048 | 0 |
| Cost at list price | about 0.0005 USD | about 0.0017 USD | 0 |
| Latency of the call | about 1 to 4 s | about 5 s | under 0.1 ms |

On Groq's free plan nothing is paid. The client leaves 6.5 s between calls to respect the limit of 10 requests per minute. Triage runs after detection, so this delay adds to MTTC but not to MTTD.

| Local detection, per window (measured) | Mean time | Tokens and cost |
|---|---|---|
| Rules and anomaly check | 0.02 ms | None |
| ML prediction with SHAP explanation | 7.7 ms (95th percentile 8.0 ms) | None |
| Training on 200 windows, done once | 1.1 s | None |

Measured on the 200 test windows of section 5.3, on our container's CPU.

**Basis of the estimates.** *Input tokens*: the exact prompts of our run on 25 December 2026, counted offline with the `o200k_base` tokenizer, plus about 75 tokens of chat template. *Output tokens*: the visible answer of the keyed run in section 6, plus an **assumed 300 hidden reasoning tokens**. *Ceiling*: the 2,048-token output cap in `llm.py`. *Prices*: Groq's list prices on 25 December 2026, 0.33 USD per million input tokens and 0.71 USD per million output tokens. *Latency*: a published speed of about 500 tokens per second and independent measurements of 1 to 4 seconds to the first answer token. Sources: [Groq model page](https://console.groq.com/docs/model/openai/gpt-oss-120b), [Groq rate limits](https://console.groq.com/docs/rate-limits), [Artificial Analysis](https://artificialanalysis.ai/providers/groq).

## 12. Deployment and user guide

```bash
pip install -r red/requirements.txt -r blue/requirements.txt    # add shap for SHAP values
python scripts/run_lab_scenarios.py                    # three scenarios, no Docker needed
PYTHONPATH=blue/app python blue/datasets/build_ml_report.py     # section 5.3
cp .env.example .env && docker compose up -d --build
python scripts/demo_live.py                            # joint exercise, asks for an approver
docker compose --profile lab up                        # optional lab containers
python -m pytest blue -q
```

On Windows, `scripts\demo.ps1 lab` and `scripts\demo.ps1 live` run the same steps. The `.env` file holds the optional model settings: `LLM_PROVIDER`, `LLM_MODEL` and `LLM_API_KEY`. Incidents can be read back with `curl http://127.0.0.1:8019/api/v1/incidents`.

## 13. Division of work

Ownership follows our signed team contract of 25 November 2026. Every member must be able to explain the whole project.

| Member | Responsibility in CNC 411 |
|---|---|
| Habiba Mahmoud Shehata (lead) | Normalization, ML detection, explainability, confusion-matrix evaluation, submission |
| Khaled Hassan Ezz | Virtual lab, SOAR vendor adapters, event store, CI |
| Zeyad Mahmoud Elhadad | Second reviewer of detection rules and ML, source of the tagged attack traffic |
| Raneen Mohamed | Second reviewer of SOAR and KPI export |
| Roqaia Ashraf Shehab | Governance rules for the Blue model (ISO 42001 register) |

**Use of AI assistants.** An AI coding assistant (Claude Code) was used to write code, tests and drafts of this report.
