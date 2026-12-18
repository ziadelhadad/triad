# Integration layer (bonus challenge)

| File | Requirement | Purpose |
|---|---|---|
| `schemas/` | I-DATA-01 | Shared v1 JSON Schemas (asset profile, finding+chain, incident, envelope) |
| `mocks/` | I-EVD-02 | Example payloads used by contract tests and the GRC API |
| `CONTRACTS.md` | I-DATA-01 | Identifiers, timestamps, status lifecycles, assurance/provenance conventions |
| `triad_integration/event_store.py` | I-DATA-02/03 | Idempotent, schema-validated, timestamp-ordered, provenance-tracked store |
| `triad_integration/purple_loop.py` | I-FLOW-01, I-DEMO-01, I-OPS-01 | End-to-end GRC→Red→Blue→GRC scenario using the real subsystem modules |

```bash
python -m pytest integration -q
PYTHONPATH="$PWD:$PWD/red/app:$PWD/blue/app:$PWD/grc/app:$PWD/integration" \
  python integration/triad_integration/purple_loop.py   # prints the traced scenario
```
