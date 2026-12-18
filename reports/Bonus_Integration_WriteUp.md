# Integrated Bonus Challenge — The Red–Blue–GRC Enterprise Platform
## TRIAD: Master Integration, Interoperability and Operational Readiness

**Course:** CNC 418 / 411 / 419 · Section 2 · **Instructor:** Dr. Muhammad Hataba · E-JUST
**Team:** Zeyad Mahmoud Elhadad (320230091) · Khaled Hassan Ezz (320230103) · Habiba Mahmoud Shehata
(320230107) · Raneen Mohamed (320230121) · Roqaia Ashraf Shehab (320230125)

> **Draft note (remove before submission).** First draft from the working codebase. The bonus is
> *extra credit on top of* the three mandatory projects; it does not replace any of them.

---

## 1. The Unified Challenge

TRIAD makes the three independently assessed systems operate as one enterprise capability. The goal
is operational integration, not three dashboards behind one login: the components exchange meaningful
information, react to one another, and preserve traceability across an exercise's lifecycle.

## 2. Shared Enterprise Context

One synthetic enterprise, **NileCart**, with assets, services, identities, dependencies, criticality
tiers and recovery requirements (`integration/mocks/assets.json`). GRC owns the asset identities;
Red and Blue consume them — they never invent their own `asset_id`.

## 3. End-to-End Information Flow (the Purple loop)

`integration/triad_integration/purple_loop.py` wires the **real** subsystem modules into one
continuous scenario:

1. **GRC** publishes asset criticality and computes inherent risk for the target asset (10/25).
2. **Red** runs a verified multi-step chain against the in-scope asset and emits a finding event
   tagged with the exercise run id.
3. **GRC** raises likelihood because the finding is verified and multi-step → risk **20/25 (Critical)**.
4. **Blue** correlates by run id, detects, explains, contains via SOAR with human sign-off, and emits
   an incident with MTTD/MTTC/MTTR.
5. **GRC** recalculates residual risk after containment → **2/25 (Low)** and generates an AAR with the
   GDPR/PDPL 72-hour clock.

Observed output:
```
GRC inherent risk for AST-WEB-SHOP = 10.0
Red emitted verified finding FND-… (3-step chain, exploit_status=verified)
GRC raised risk after verified chain -> 20.0 (Critical)
Blue emitted incident INC-… (contained via fortigate, approved by habiba (SOC lead))
GRC recalculated residual after containment -> 2.0 (Low)
GRC produced AAR for INC-…; GDPR deadline …
```
`[SCREENSHOT: the loop output]`

## 4. Interoperability & Data Integrity

- **Documented contracts** (`integration/CONTRACTS.md`, `integration/schemas/*.schema.json`): shared
  identifiers, RFC-3339 UTC timestamps, severity/risk semantics, status lifecycles, data ownership.
- **Shared event store** (`event_store.py`): idempotent on `event_id`; schema-validated; ordered by
  each event's own timestamp (so late / out-of-order delivery is safe); provenance-tracked so any
  record can be traced to its upstream sources.
- **Validation & explainability of consumed data:** malformed events are rejected **and recorded**,
  never silently dropped; each record carries an `assurance` label (ai_generated / verified /
  human_approved) so AI conclusions are distinguishable from verified observations and human
  decisions.

## 5. Operational Experience & Traceability

Every record links back: **asset → finding → incident → risk update → AAR**. The incident's
`provenance.derived_from` names the finding; the finding names the asset. `[SCREENSHOT: a trace from
the dashboard once built.]`

## 6. Resilience & Failure Handling

`integration/tests/test_failure_injection.py` shows the enterprise record staying correct under a
storm of duplicates, garbage/malformed events, out-of-order delivery, and partial availability (one
subsystem silent). `[SCREENSHOT: the failure-injection test run.]`

## 7. Adversarial Capability

The Red chain is verified end to end and correlated by Blue. **Closed-loop evasion round
(extra credit):** `[TEAM/Claude: Red varies timing/encoding/technique to evade Blue's detector; Blue
detects/explains/contains the variant live; GRC updates residual risk in real time — see the
follow-up branch.]`

## 8. AI Engineering & Accountability

Model selection, prompts, context sources, evaluation and failure modes are documented per subsystem.
Deterministic oracles (Red) and the confusion matrix (Blue) provide reproducible evidence; the
`assurance` field and the human sign-off provide clear approval boundaries. `[TEAM: complete
docs/ai-components.md with the exact models and prompts used.]`

## 9. Safety & Scope

All offensive activity and containment stay on the isolated Docker network; the CNC 418 allowlist
remains mandatory; only synthetic data is used; high-impact actions require authorisation and are
audited.

## 10. Joint Purple Team Demonstration (plan)

The demo is the Section-7 five-step scenario: GRC context → Red exercise → Blue detect/contain → GRC
risk update → traceability walk-through. `[TEAM: record as one continuous take; be ready for an
injected variation.]`

## 11. Evidence Checklist (Section 9)

| Evidence | Status |
|---|---|
| Integrated architecture & data-flow diagram | ✅ `docs/architecture.md` |
| API contracts, example requests/responses, identifiers, lifecycle | ✅ `integration/` |
| Reproducible end-to-end scenario with correlated records | ✅ `purple_loop.py` (add the exported run bundle) |
| Failure-oriented testing evidence | ✅ `test_failure_injection.py` (+ `[TEAM]` the evasion round) |
| Record of human approvals / AI-vs-verified outputs | ✅ `assurance` + SOAR audit log |
| Technical defense: every member can explain the integration | `[TEAM]` rehearse |

## Appendix — Requirement traceability
See `docs/requirements-traceability.md` (IDs I-* and X-*).
