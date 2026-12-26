# n8n glue workflows

Per Dr. Hataba's rules, n8n is **self-hosted in docker-compose** and used for **glue only** —
webhooks, human approvals and alerts — never as the core engine. Import these JSON files in the n8n
UI (Settings → Import). They call the Cyber Pulse APIs; they contain no secrets (set credentials in n8n).

| File | Purpose |
|---|---|
| `containment_approval.json` | Webhook receives a `pending_approval` SOAR action → posts an approval request → on approve, calls back Blue to execute; on reject, logs and closes. |
| `breach_notification_alert.json` | Webhook receives a GRC incident whose AAR has a GDPR/PDPL deadline → sends an alert so the 72-hour clock is not missed. |
