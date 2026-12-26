# Cyber Pulse architecture & data flow

```
                        ┌───────────────────────────── GRC (CNC 419) ─────────────────────────────┐
                        │  asset profiles · ISRM risk engine · RAG mapping · BIA · optimizer · AAR │
                        └───────▲───────────────────────────────────────────────────▲─────────────┘
          GET /assets/profile  │ (criticality, MTD, standards)      POST /findings   │ POST /incidents
                        ┌───────┴────────┐                          ┌────────────────┴──────┐
                        │  RED (CNC 418) │ ── verified finding ────▶ │     BLUE (CNC 411)     │
                        │  agent + chain │   (JSON / SARIF, tagged  │  normalize · detect ·  │
                        │  + oracles     │    X-Exercise-Run-ID)    │  explain · SOAR + HITL │
                        └───────▲────────┘                          └───────────┬────────────┘
                                │                 tagged traffic                 │ incident (MTTD/C/R)
                                └──────────── isolated Docker lab ───────────────┘
                                   (internal network, hard-coded allowlist)

        Shared event store (integration/): idempotent, schema-validated, timestamp-ordered,
        provenance-tracked. Assurance on every record: ai_generated | verified | human_approved.
```

## The Purple loop (bonus §7, `integration/triad_integration/purple_loop.py`)
1. **GRC** publishes asset criticality; computes inherent risk for the target asset.
2. **Red** runs a verified multi-step chain against the in-scope asset; emits a finding event (tagged with the exercise run id).
3. **GRC** raises likelihood because the finding is *verified* and *multi-step* → risk goes Critical.
4. **Blue** correlates by run id, detects, explains, contains via SOAR with human sign-off; emits an incident with MTTD/MTTC/MTTR.
5. **GRC** recalculates residual risk after containment → Low; generates an AAR with the GDPR/PDPL 72-hour clock.

Every record is traceable: asset → finding → incident → risk update → AAR. AI-generated outputs,
verified observations and human-approved decisions are distinct (`assurance` field).

## Resilience (bonus §4, `integration/tests/test_failure_injection.py`)
The event store stays correct under a storm of duplicates, malformed/garbage events (rejected and
recorded, never silently dropped), out-of-order delivery (ordered by each event's own timestamp),
and partial availability (one subsystem silent).

## Adversarial rounds (bonus §4)
- **Concept drift** (`blue/app/triad_blue/drift.py`, B-EVAL-04): modified variants the rules were not
  tuned for (slow spray under threshold, AES Kerberoast, padded-entropy DNS tunnel). The system **fails
  safe** — undetected variants trigger no disruptive auto-containment, and the blind spot is explained.
- **Closed-loop evasion** (`integration/triad_integration/closed_loop.py`, I-ADV-01): Red evades Blue;
  Blue fails safe; GRC raises residual risk to reflect the unverified exposure rather than hiding it.
