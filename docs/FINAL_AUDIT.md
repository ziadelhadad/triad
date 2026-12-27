# Final audit: 30 review findings checked against the code

Checked 26 December 2026 on `main` (f5ce53a), by reading the code, running it, and running the Docker
services. Fixes are on the branch of this file. The demo numbers did not change: 10, 20, 25, then 2.5.

**Verdict in one line.** Most facts in the review are right. Many were already admitted in our reports.
Three parts are wrong or overstated (10 partly, 18, 24). It also missed three real problems (section 3).

## 1. Verdict table

| # | Finding | Verdict | What happened |
|---|---|---|---|
| 1 | Blue container only has `/health` | Right | Fixed: detection, triage and approval gate served |
| 2 | Triage cannot be imported in the Blue image | Right | Fixed |
| 3 | SHAP missing in the image | Right, no effect on the demo | Already stated in `blue/requirements.txt`. Live alerts come from rules, not SHAP |
| 4 | OpenAPI file misses 8 paths | Right (plus `GET /findings`) | Fixed, with an automatic check |
| 5 | n8n approval is a placeholder | Right, and worse: see section 2 | Fixed |
| 6 | Live detection is rules, ML is separate | Right, already admitted | CNC 411 sections 8, 9 and ADR 2 |
| 7 | Containment is simulated | Right, already admitted | CNC 411 sections 1, 4C and 8. A `simulated` field was added |
| 8 | Residual risk 0 gets the wrong band | Right, a real bug | Fixed |
| 9 | RPO 0 returned as -1 | Right, a real bug | Fixed |
| 10 | Control effect counted twice | Partly right | Repeating a control does **not** count twice. The 40% + 50% sum is a stated assumption. Kept, now tested and explained |
| 11 | RPO only checked for being set | Right, already admitted | CNC 419 section 8. Optional backup-age check added |
| 12 | MTTR not measured | Right, already admitted | A later update can record it (test added). It stays empty, never zero |
| 13 | Events only in memory | Right, already admitted | CNC 419 section 10 and ADR 4. Not changed |
| 14 | Two storage implementations | Right | Same schemas and duplicate rule. Remaining differences are in `REMAINING_LIMITATIONS.md` |
| 15 | An older message replaces a newer one | Right, a real bug | Fixed |
| 16 | Stale data and downtime | Partly right | Fixed for missing data and GRC being down. Age of `updated_at` is still not checked |
| 17 | HTTP 200 is not always success | Right, low impact | The demo sends unique IDs, so it was never wrong. It now reads the reply and warns |
| 18 | Fixed example values shown as results | Mostly wrong | 41.2, 96.0 and 0.87 are in no report. The reports use measured values. A label was added in the code |
| 19 | One failed request stops the dashboard | Right | Fixed. The "WebSocket" claim appears nowhere in our files |
| 20 | Synthetic data bias | Right, already admitted | CNC 411 section 5.3 |
| 21 | Threshold chosen on test data | Right, already admitted | Now measured: F1 0.949 instead of 0.959 |
| 22 | 0.4 in the report, 0.5 in the code | Right | Explained in `DEFENSE_QA.md` |
| 23 | Run ID does not influence ML | Right, a good result | Test added with the trained model |
| 24 | AI cost figures are estimates | Not a flaw | All three reports already label them as estimates |
| 25 | Approver identity not verified | Right, already admitted | CNC 419 ADR 3. Also written in the API file |
| 26 | M/E numbers are our own mapping | Right, already admitted | Stated in the SRS and in all three reports |
| 27 | Unfinished requirements | Right | `REQUIREMENTS_STATUS.md` |
| 28 | Cyber Pulse and TRIAD naming | Small gap | Explained in the README. The SRS already did |
| 29 | ADRs | Partly right | Each report has 4 ADRs with context, decision and consequences. "Alternatives" has no heading of its own |
| 30 | Submission files, videos | Right | No video is in the repository or project folder. This is a task for the team |

## 2. Fixes in detail

**1 and 2. Blue service.** Cause: the container ran a day-one placeholder, and triage imports the language-model
client from the Red package, which was not copied. Files: `blue/app/main.py`, `blue/Dockerfile`. Before, inside
the container: `triad_blue.triage FAIL No module named 'triad_red'`, paths `['/health']`. After: import OK, and
detection, triage, approval and audit endpoints answer. Only the model client and planner file are copied, no
attack code. Test: `blue/tests/test_blue_api.py`. Limit: no login, and the demo script still calls the modules directly.

**4. API contract.** Cause: endpoints were added without updating the file. It also used a null syntax that is
invalid in OpenAPI 3.0, so it is now 3.1. Files: `integration/openapi/cyber-pulse-openapi.yaml`. Test:
`integration/tests/test_openapi_contract.py` compares every path and method with the running app, and checks real
replies against the schemas. `openapi-spec-validator` reports OK.

**5. n8n.** Cause: the approval step did nothing, so an activated workflow went straight on to "execute". The first
condition also read the wrong field, so it would not have matched a real request. Files: `integration/n8n/`. Run in
n8n 1.70.0 with the Blue container: before a decision, 0 containments; approve with a name, 1; reject, still 1;
approve without a name, still 1. The breach workflow returns `status: draft, delivered: false`. With the
wait shortened to 5 seconds and nobody answering, it ended as `expired` with 0 containments.

**7 and 16. Containment.** Cause: a missing asset tier was treated as tier 4 (least important), so a host could be
isolated without approval. Now an unknown tier counts as critical. With GRC stopped, the Blue container answered
`pending_approval, asset_profile: unavailable`. File: `soar.py`. Tests: `test_soar.py`, `test_blue_api.py`.

**8. Risk band.** Cause: `residual or inherent`, and 0 counts as "empty" in Python. This could happen live: two
different containments on one asset gave remaining risk 0.0 with band Medium. Files: `risk.py`. Tests: `test_risk.py`
(all bands, zero, not assessed), `test_event_updates.py`.

**9 and 11. Recovery check.** Cause: `rpo or -1`. Zero is now kept, "not set" stays empty, and negative times are
refused. `backup_age_minutes` is optional. Without it, the message says the RPO is not verified. File: `bia.py`.
Test: `test_bia.py`.

**15. Late messages.** Cause: the last message to arrive always won. Before: an old "open" message put the shop's
risk back from 1 to 10. Now GRC keeps the newer record by `produced_at` and answers `stale: true`. File:
`grc/app/main.py`. Test: `test_event_updates.py`.

**17, 18 and 19.** `demo_live.py` warns if GRC did not store an event. The example values are labelled in
`purple_loop.py`. The dashboard updates each part separately. In a browser test it showed "Live", "Partly connected",
"Not connected, data is from ..." and "Live" again, with no script errors.

**21 and 23. ML.** `blue/datasets/check_threshold_choice.py` picks the threshold on training data only. The published
report file is unchanged. The run ID test uses 200 windows with the right, a missing and a wrong ID.

## 3. Problems the review missed

1. Unknown asset tier skipped the approval gate (fixed, see 7 and 16).
2. The requirements matrix pointed to 7 files or folders that do not exist, and marked 5 items as done that are only
   partly done. Corrected: 143 done, 14 in progress, 14 to do, 1 stretch.
3. `docs/submission/compliance-check.md` had old ML numbers that did not match the report. Corrected.

## 4. Test evidence

| Check | Result |
|---|---|
| Whole test suite | 226 passed, 0 failed (181 before, 45 new) |
| Full demo against the Docker containers | 6 chains verified, risk 10, 20, 25, 2.5 |
| GRC, Blue, NileCart and n8n containers | Built or pulled and running |
| Not run here | Demo with a real Groq key, Windows, the optional `lab` and `llm` profiles |

**Effect on the submitted PDFs.** None of the result numbers change. The PDFs still say 181 tests, which was correct
for the submitted version. The CNC 419 sentence about RPO and backups stays true for the demo.

**To undo everything:** the version before these changes is `main` at f5ce53a.
