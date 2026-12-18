# Cross-course contracts (v1)

Owner: integration lead (KE). Changing anything here needs an ADR and two approvals (team contract §4).
Machine-readable source of truth: `integration/schemas/*.schema.json`. Examples: `integration/mocks/`.

## Endpoints (served by GRC)

| Direction | Endpoint | Body |
|---|---|---|
| GRC → Red, Blue | `GET /api/v1/assets/profile[?asset_id=]` | `asset_profile` (list or one) |
| Red → GRC (and Blue) | `POST /api/v1/findings` | envelope + `finding` |
| Blue → GRC | `POST /api/v1/incidents` | envelope + `incident` |

## Shared identifiers

| Id | Format | Owner | Notes |
|---|---|---|---|
| `asset_id` | `AST-…` | GRC | Red/Blue never invent asset ids |
| `exercise_run_id` | `EXR-YYYYMMDD-XXXX` | Red | Sent on every Red request as `X-Exercise-Run-ID` |
| `finding_id` | `FND-` + 12 hex | Red | |
| `incident_id` | `INC-` + 12 hex | Blue | |
| `event_id` | UUID | producer | Idempotency key |

## Conventions
- **Timestamps:** RFC 3339, UTC, `Z` suffix. Consumers order by the payload's own time
  (`observed_at`, `detected_at`), never by arrival, so late/out-of-order events are handled.
- **Duplicates:** a repeated `event_id` returns `{"duplicate": true}` and changes nothing.
- **Malformed / unknown asset:** HTTP 422 with the list of errors; nothing is stored.
- **Assurance** on every record: `ai_generated` (model output, unchecked) · `verified`
  (deterministic oracle passed) · `human_approved` (named human signed off). UIs show it as a badge.
- **Provenance:** `provenance.derived_from` lists upstream ids so any record can be traced back.
- **Severity:** `criticality_tier` 1 (mission-critical) … 4 (low). CVSS 3.1 for findings.

## Lifecycles
- Finding: `rejected_unverified` (kept in Red audit log only) → `partial` → `verified` (exported).
- Incident `residual_status`: `open` → `contained` → `remediated`; or `accepted` (needs CISO sign-off) / `false_positive`.
- `containment_action = pending_approval` while a high-impact action waits for a human.
