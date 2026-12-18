# CNC 419 — Standard-neutral AI GRC & Resilience platform

Governance nerve centre: publishes asset criticality to Red/Blue, ingests their live events, and
turns them into risk, treatment and resilience decisions — with every AI output traceable to evidence.

## Modules (this branch)
| File | Requirement | Purpose |
|---|---|---|
| `risk.py` | G-RSK-01/03/04 | Pluggable ISRM engine (ISO 27005/NIST 800-30, OCTAVE-Allegro). Verified findings raise likelihood; containment lowers residual. Scores recomputed, drivers recorded |
| `bia.py` | G-BIA-01/02/03 | Validates **RTO+WRT ≤ MTD** and **RPO** separately; recommends resumption site by RTO + budget |
| `optimizer.py` | G-TRT-01/02/03 | Budget-capped 0/1-knapsack safeguard selection across Mitigate/Transfer/Avoid/Accept; uncovered risks flagged for CISO sign-off |
| `aar.py` | G-BIA-05/06 | After-Action Review from Blue incident timelines (MTTD/MTTC/MTTR) + GDPR/PDPL 72h breach clock |
| `threat_model.py` | G-RSK-02 | STRIDE + Single-Point-of-Failure detection from the asset dependency graph |

Coming next: RAG ingestion + cross-framework mapping engine (Pillar I, §3), and the dashboard.

```bash
python -m pytest grc/tests -q
```
