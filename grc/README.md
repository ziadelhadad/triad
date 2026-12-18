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
## RAG + cross-framework mapping (grc/4-rag-mapping-engine)
| File | Requirement | Purpose |
|---|---|---|
| `standards/catalogue.json` | G-ING-02 | Control excerpts + concept tags for ISO 27001/42001, PCI-DSS, GDPR, PDPL, NIST 800-53 |
| `rag.py` | G-ING-01, G-MAP-06 | Pluggable-embedding RAG store; lexical fallback offline; ingests unseen uploaded documents into retrievable requirements |
| `mapping.py` | G-MAP-01..09 | Concept-based relationship classification (equivalent/overlapping/partial/framework-specific) with rationale + evidence; many-to-many; gap detection; **GDPR-erasure vs PDPL-retention conflict**; auditable trace |

Mapping is concept-based, not keyword-based: lexical similarity is reported separately, never used
as the basis for a claim. Paywalled standard text (ISO, PCI) is summarised; licensed full text can
be dropped into `catalogue.json` or ingested as a document.
