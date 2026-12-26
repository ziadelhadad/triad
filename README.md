# Cyber Pulse — Integrated AI-Driven Red–Blue–GRC Cybersecurity Platform

E-JUST capstone (Dr. Muhammad Hataba, Fall 2026) — CNC 418 Software Security · CNC 411 Fundamentals of
Cybersecurity · CNC 419 IT Security and Risk Management.

**Name.** The project is called Cyber Pulse. TRIAD was the earlier working name. It remains in the repository
name, the Python packages (`triad_red`, `triad_blue`, `triad_grc`) and older documents.

Team: Zeyad Mahmoud Elhadad · Khaled Hassan Ezz · Habiba Mahmoud Shehata (lead) · Raneen Mohamed · Roqaia Ashraf Shehab

| Folder | System | Course |
|---|---|---|
| `red/` | AI Red Team agent — planned attack chains, verified findings, JSON/SARIF | CNC 418 |
| `blue/` | Vendor-agnostic Blue Team pipeline — normalisation, explainable detection, SOAR | CNC 411 |
| `grc/` | Standard-neutral GRC & resilience platform — RAG mapping, risk, BIA, AAR | CNC 419 |
| `integration/` | Shared schemas, contracts, mocks, end-to-end tests | Bonus |
| `docs/` | Requirements traceability matrix, ADRs, architecture | all |

**Start here:** [`docs/requirements-traceability.md`](docs/requirements-traceability.md) — every requirement in the
handout with an ID, owner and the evidence that proves it. Reference IDs in issues and PRs.

## Quick start

```bash
cp .env.example .env
docker compose up --build            # GRC :8019, Red :8018, Blue :8011, Juice Shop (internal)
curl http://127.0.0.1:8019/api/v1/assets/profile
python -m pytest -q                  # contract + API tests
```

All targets and lab hosts run on an `internal` Docker network with no route out
(see [ADR-0001](docs/adr/0001-docker-only-lab-no-eve-ng.md)). Only synthetic data is used.

## What runs where

| Part | Where it runs |
|---|---|
| GRC API and dashboard (`:8019`), NileCart shop (`:8020`) | Docker |
| Blue API (`:8011`): rule detection, triage, approval gate | Docker. Containment is simulated |
| Full Red, Blue, GRC exercise | `python scripts/demo_live.py` on the host, against the containers |
| Red container (`:8018`) | Health check only |
| ML detector | Offline training and evaluation in `blue/datasets/`, not in the live path |

Honest status: [`docs/REQUIREMENTS_STATUS.md`](docs/REQUIREMENTS_STATUS.md) and
[`docs/REMAINING_LIMITATIONS.md`](docs/REMAINING_LIMITATIONS.md).

## Working rules (from the team contract)
- Branches `<area>/<issue#>-short-name`, Conventional Commits, squash-merge, protected `main`.
- Every PR: CI green + one approval from outside the author's subsystem; allowlist/containment/schema changes need two.
- `pre-commit install` once — secret scanning is mandatory. Secrets only in `.env`.
- AI-assisted code is allowed, but you must be able to explain every line you merge.
