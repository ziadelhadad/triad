# CNC 411 — Vendor-agnostic AI Blue Team pipeline

Ingests heterogeneous telemetry, detects multi-stage attacks with an **explanation on every
alert**, evaluates itself with a confusion matrix, and contains threats through vendor-neutral
SOAR with human-in-the-loop guardrails. No EVE-NG — see [ADR-0001](../docs/adr/0001-docker-only-lab-no-eve-ng.md).

## Modules (this branch)
| File | Requirement | Purpose |
|---|---|---|
| `schema.py` | B-TEL-06 | Unified event; detection never sees the source vendor |
| `parsers.py` | B-TEL-01..05 | FortiGate, Cisco ASA, Windows Security events, Linux auth/sudo → unified event |
| `detect.py` | B-DET-01, B-XAI-01/02, B-ARC-09 | Hybrid rules + entropy anomaly; password spray (T1110.003), Kerberoasting (T1558.003), SSH brute (T1110.001), DNS tunnelling (T1071.004). Every alert has evidence + separate confidence |
| `evaluate.py` | B-EVAL-01/02/03 | Confusion matrix (P/R/F1/Acc), threshold sweep, FPR-capped threshold selection |
| `dataset.py` | B-ARC-04 | Reproducible balanced benign/malicious labeled dataset |
| `soar.py` | B-SOAR-01, B-ARC-07/08, B-XAI-03 | One decision → FortiGate/Cisco/nftables/Samba-AD/Linux adapters; high-impact actions on protected assets need human sign-off; full audit log |

## Evaluation
`blue/datasets/evaluation_report.json` is generated from the labeled dataset (300 windows, seed
1337). On this clean synthetic set the hybrid detector separates benign from malicious cleanly;
the **concept-drift** experiment (B-EVAL-04, modified/unseen variants) is the next branch and will
show where the model's blind spots are and how it fails safe rather than silently misclassifying.

```bash
python -m pytest blue -q
```

## HTTP service (port 8011)
| Endpoint | What it does |
|---|---|
| `GET /health` | Says which detector is live (rules) and that ML is offline only |
| `POST /api/v1/detect` | `{"source": "web", "records": [...]}` to explained alerts, rules only |
| `POST /api/v1/triage` | One alert to a priority and next step |
| `POST /api/v1/containment/execute` | Approval gate, then the vendor command. **Simulated**, nothing is sent |
| `GET /api/v1/containment/audit` | Every decision since the service started |

If GRC cannot be reached, the asset counts as protected and a person must decide. The API has no login.
