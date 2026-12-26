# Integrated Bonus Challenge — The Red–Blue–GRC Enterprise Platform
## Cyber Pulse: Master Integration, Interoperability and Operational Readiness

**Course:** CNC 418 / 411 / 419 · Section 2 · **Instructor:** Dr. Muhammad Hataba · E-JUST
**Team:** Zeyad Mahmoud Elhadad (320230091) · Khaled Hassan Ezz (320230103) · Habiba Mahmoud Shehata
(320230107) · Raneen Mohamed (320230121) · Roqaia Ashraf Shehab (320230125)

The bonus is extra credit on top of the three mandatory projects; it does not replace any of them.

---

## 1. The Unified Challenge

Cyber Pulse makes the three independently assessed systems operate as one enterprise capability. The goal
is operational integration, not three dashboards behind one login: the components exchange meaningful
information, react to one another, and preserve traceability across an exercise's lifecycle.

## 2. Shared Enterprise Context

One synthetic enterprise, **NileCart**, with assets, services, identities, dependencies, criticality
tiers and recovery requirements (`integration/mocks/assets.json`). GRC owns the asset identities;
Red and Blue consume them — they never invent their own `asset_id`.

![Figure 1. Integrated architecture and data flow. Each arrow is a message in a shared, versioned format, and `exercise_run_id` links the finding, the alert, the incident and the risk change.](img/architecture.png){width=92%}

## 3. End-to-End Information Flow (the Purple loop)

`integration/triad_integration/purple_loop.py` wires the **real** subsystem modules into one
continuous scenario:

1. **GRC** publishes asset criticality and computes inherent risk for the target asset.
2. **Red** runs a verified multi-step chain against the in-scope asset and emits a finding event
   tagged with the exercise run id.
3. **GRC** raises likelihood because the finding is verified and multi-step → risk **20/25 (Critical)**.
4. **Blue** correlates by run id, detects, explains, contains via SOAR with human sign-off, and emits
   an incident with MTTD/MTTC/MTTR.
5. **GRC** recalculates residual risk after containment → **2/25 (Low)** and generates an AAR with the
   GDPR/PDPL 72-hour clock.

Real output of `python -m triad_integration.purple_loop` (the approver name is genericised here):
```
GRC inherent risk for AST-WEB-SHOP = 10.0
Red emitted verified finding FND-… (3-step chain, exploit_status=verified)
GRC raised risk after verified chain -> 20.0 (Critical)
Blue emitted incident INC-… (contained via fortigate, approved by a named SOC lead)
GRC recalculated residual after containment -> 2.0 (Low)
GRC produced AAR for INC-…; GDPR deadline …

risk: inherent 10.0 -> after finding 20.0 -> after containment 2.0
events in store: 2, rejections: 0
```

The full joint demo (`scripts/demo_live.py`) runs the same loop against the running NileCart service
with all six attack chains; its output is in section 6 of each course report.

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
`provenance.derived_from` names the finding; the finding names the asset. The Cyber Pulse console shows this
chain on its Risk and Red views, and `GET /api/v1/mappings` and the risk register expose the same
links over the API.

## 6. Resilience & Failure Handling

`integration/tests/test_failure_injection.py` shows the enterprise record staying correct under a
storm of duplicates, garbage/malformed events, out-of-order delivery, and partial availability (one
subsystem silent). `scripts/panel_checks.py payloads` sends the same cases to the GRC API. A broken or
repeated message never moves the risk (error texts shortened):
```
valid finding            HTTP 200  {'accepted': True, 'duplicate': False}             risk=20.0
same finding again       HTTP 200  {'accepted': False, 'duplicate': True}             risk=20.0
missing cwe_id           HTTP 422  ["<root>: 'cwe_id' is a required property"]        risk=20.0
timestamp 'yesterday'    HTTP 422  ["observed_at: 'yesterday' is not a 'date-time'"]  risk=20.0
asset GRC does not know  HTTP 422  ['unknown target_asset AST-UNKNOWN']               risk=20.0
```

## 7. Adversarial Capability

The Red chain is verified end to end and correlated by Blue. **Closed-loop evasion round:**
`integration/triad_integration/closed_loop.py` has Red launch three evasive variants that each slip
under a Blue signature; Blue fails safe (no disruptive auto-containment on an unproven detection) and
GRC raises the residual risk to reflect the unverified exposure. Real output:
```
=== kerberoast_aes ===
Red launched evasive variant 'kerberoast_aes' (T1558.003); Blue detection confidence 0.0
Blue signature evaded (signature keys on RC4 (0x17); AES tickets (0x12) are not flagged);
  FAIL-SAFE: no disruptive auto-containment. GRC raises residual to reflect unverified exposure
GRC residual now 10.5 (Medium)      [baseline was 7.0]
```
The other two variants behave the same way:
```
=== password_spray_slow ===
Red launched evasive variant 'password_spray_slow' (T1110.003); Blue detection confidence 0.0
Blue signature evaded (signature requires >=5 distinct users; 4 slips under it);
  FAIL-SAFE: no disruptive auto-containment. GRC raises residual to reflect unverified exposure
GRC residual now 10.5 (Medium)
=== dns_tunnel_padded ===
Red launched evasive variant 'dns_tunnel_padded' (T1071.004); Blue detection confidence 0.0
Blue signature evaded (entropy anomaly needs mean >=3.5 bits; padded dictionary labels stay below);
  FAIL-SAFE: no disruptive auto-containment. GRC raises residual to reflect unverified exposure
GRC residual now 10.5 (Medium)
```
"Fail safe" does not mean "detected": all three attacks were missed, and the register shows the gap. The trained ML detector does catch sprays of this shape; see
the Blue report, section 5.

## 8. AI Engineering & Accountability

Model selection, prompts, context sources, evaluation and failure modes are documented per subsystem
in `docs/ai-components.md`. With a key the Red planner and the Blue alert triage call Groq
(`openai/gpt-oss-120b`); with no key both fall back to the deterministic `EchoLLM`. Deterministic
oracles (Red) and the confusion matrix (Blue) provide reproducible evidence; the `assurance` field and
the human sign-off provide clear approval boundaries. The AI never decides success and never contains a
critical asset on its own.

## 9. Safety & Scope

All offensive activity and containment stay on the isolated Docker network; the CNC 418 allowlist
remains mandatory; only synthetic data is used; high-impact actions require authorisation and are
audited.

## 10. Joint Purple Team Demonstration

The demo is the Section-7 five-step scenario: GRC context → Red exercise → Blue detect/contain → GRC
risk update → traceability walk-through, run as one continuous take with the team ready for an injected
variation. `scripts/demo_live.py` (or `scripts\demo.ps1 live` on Windows) runs this end to end.

## 11. Evidence Checklist (Section 9)

| Evidence | Status |
|---|---|
| Integrated architecture & data-flow diagram | Done — Figure 1 and `docs/architecture.md` |
| API contracts, example requests/responses, identifiers, lifecycle | Done — `integration/` |
| Reproducible end-to-end scenario with correlated records | Done — `purple_loop.py` and `demo_live.py` |
| Failure-oriented testing evidence | Done — `test_failure_injection.py` and the evasion round in `closed_loop.py` |
| Record of human approvals / AI-vs-verified outputs | Done — `assurance` field + SOAR audit log |
| Technical defense: every member can explain the integration | Team — rehearse before the defense |

## Appendix — Requirement traceability
See `docs/requirements-traceability.md` (I-* and X-* identifiers).
