# Status of M01 to M12 and E01 to E08

**These codes are our own mapping.** We did not have the instructor's official list (see `docs/submission/SRS.md`).
Checked 26 December 2026. "Runtime" means we saw it work in a running service or script, not only in a unit test.

| Status | Count | Codes |
|---|---|---|
| FULLY IMPLEMENTED | 9 | M01, M03, M04, M05, M08, M12, E03, E05, E07 |
| PARTIALLY IMPLEMENTED | 8 | M02, M07, M10, M11, E01, E04, E06, E08 |
| SIMULATED | 2 | M06 (log sources), M09 (containment) |
| NOT IMPLEMENTED | 1 | E02 |

Nothing is only mocked or unverified. The files in `integration/mocks/` are test inputs.

| ID | Requirement | Status | Code and main functions | Test | Runtime evidence | Limitation |
|---|---|---|---|---|---|---|
| M01 | Publish asset profiles | FULLY | `grc/app/main.py` `asset_profiles` | `test_api.py` | GRC container, used by the demo | Fixed seed data, age not checked |
| M02 | Planned attack chains, ordered by GRC priority | PARTIALLY | `red/app/triad_red/planner.py` `plan_attacks`, `grc_client.py` `assets_in_scope` | `test_live_chain.py` and the other chain tests | 6 chains verified in the demo | The GRC sort exists, but the demo has one main target, so it does not change the order |
| M03 | Prove an attack before reporting it | FULLY | `oracles.py` | `test_oracles.py` | Each demo step names its check | The browser check is unit-tested only |
| M04 | Export JSON and SARIF | FULLY | `findings.py`, `sarif.py` | `test_findings_sarif.py` | GRC accepts the JSON | None known |
| M05 | Fixed target allowlist | FULLY | `allowlist.py`, `transport.py` | `test_allowlist.py`, `test_allowlist_fixed.py` | `panel_checks.py allowlist` | None known |
| M06 | One event format | SIMULATED | `parsers.py`, `schema.py` | `test_parsers.py` | `run_lab_scenarios.py`; NileCart web log is real | Vendor logs are generated in the right format |
| M07 | Hybrid detection with explanations | PARTIALLY | `detect.py` `Detector.detect`, `ml.py` `MLDetector` | `test_detect.py`, `test_ml.py` | Rules live in the demo and Blue API | ML is offline only |
| M08 | Confusion matrix | FULLY | `evaluate.py` `confusion`, `dataset.py` | `test_evaluate.py`, `test_dataset_eval.py` | `build_ml_report.py`, `check_threshold_choice.py` | Synthetic data |
| M09 | Containment with approval | SIMULATED | `soar.py` `SOAR.act`, `blue/app/main.py` | `test_soar.py`, `test_blue_api.py` | Demo and Blue container | Commands are not sent to devices |
| M10 | Read documents and map frameworks | PARTIALLY | `rag.py` `extract_requirements`, `mapping.py` `MappingEngine` | `test_rag_mapping.py`, `test_compliance_and_acceptance.py` | `POST /compliance/ingest-document` | Word index and concept tags, no language model; 18 controls |
| M11 | Risk, budget, recovery, sign-off | PARTIALLY | `risk.py`, `optimizer.py`, `bia.py`, `csirt.py` | `test_risk.py`, `test_optimizer.py`, `test_bia.py`, `test_csirt.py` | Risk register, sign-off and escalation over the API; the rest in `panel_checks.py` | Optimizer and recovery check have no API. Approver identity is not verified |
| M12 | Shared IDs, checked and repeat-safe events | FULLY | `event_store.py`, `grc/app/main.py` `_ingest` | `test_event_store.py`, `test_event_updates.py`, `test_openapi_contract.py` | Demo and `panel_checks.py payloads` | Memory only |
| E01 | Chain against an unseen target | PARTIALLY | The six `*_chain.py` files | `test_heldout_variant.py` | Unit test on a changed NileCart | 3 chains adapt fully, 3 only partly |
| E02 | Adapt to a web firewall | NOT IMPLEMENTED | None | None | None | No firewall in the lab |
| E03 | Changed attacks fail safe | FULLY | `drift.py` `run_drift` | `test_drift.py` | `panel_checks.py variants` | The rules miss all three variants. Nothing is blocked wrongly |
| E04 | Red evades, Blue reacts, GRC updates | PARTIALLY | `closed_loop.py` `run_closed_loop` | `test_closed_loop.py` | `panel_checks.py variants` | Runs in one Python process, not through the containers |
| E05 | Report conflicting laws | FULLY | `mapping.py` `conflicts` | `test_rag_mapping.py` | `GET /conflicts`, dashboard | Small catalogue |
| E06 | Survive bad, late and repeated events | PARTIALLY | `event_store.py`, `grc/app/main.py` `_ingest`, `blue/app/main.py` `_asset` | `test_failure_injection.py`, `test_event_updates.py`, `test_blue_api.py` | GRC stopped while Blue ran | Old asset data is not detected |
| E07 | After-action review and 72-hour clock | FULLY | `aar.py` `build_aar` | `test_aar_threat.py` | Last lines of the demo | Two extra PDPL duties are not in the timer |
| E08 | n8n approvals and alerts | PARTIALLY | `integration/n8n/*.json` | Run by hand in n8n 1.70.0 | Approve, reject, no name, and timeout | Notices are drafts, never sent. Not in the scripted demo |
