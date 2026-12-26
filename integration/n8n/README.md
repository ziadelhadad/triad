# n8n glue workflows

Per Dr. Hataba's rules, n8n is **self-hosted in docker-compose** (`docker compose --profile glue up`)
and used for **glue only**, never as the core engine. Import these JSON files in the n8n UI. They
contain no secrets, they are exported inactive, and the scripted demo does not use them.

| File | What it does | What it does not do |
|---|---|---|
| `containment_approval.json` | Takes a `pending_approval` action and replies with a `decide_at` address. Then it **waits** until a person posts a decision there. Approve calls Blue, reject closes, no valid answer in 4 hours ends as `expired`. | It does not check who the person is. Blue's containment is simulated. |
| `breach_notification_alert.json` | Turns an after-action review with a 72-hour deadline into a notice with `status: draft`, `delivered: false`. | It sends nothing. No mail node is connected. |

Try the approval, with both services running and the workflow switched on:

```bash
curl -X POST localhost:5678/webhook/triad/approval -H 'Content-Type: application/json' -d '{
  "status":"pending_approval","action":"block_ip","target":"10.10.0.9","vendor":"fortigate",
  "target_asset":"AST-WEB-SHOP","explanation":{"summary":"8 web attack classes"}}'
# then, to the decide_at address in the reply:
curl -X POST '<decide_at>' -H 'Content-Type: application/json' -d '{"decision":"approve","approved_by":"Habiba"}'
```
