# Remaining limitations

Say these openly if asked. All are true after the fixes in `FINAL_AUDIT.md`.

| Area | Limitation | What a real product would need |
|---|---|---|
| Live detection | Rules and one DNS check only. ML runs offline | Serve the trained model and test it on real logs |
| ML results | Synthetic data. The model partly learned "no DNS means attack" from our generator | Real labelled logs |
| ML threshold | The published 0.96 used a threshold chosen on the test half. Chosen on training data it is 0.95 | Separate validation data from the start |
| SHAP | Not in the Blue image. Without it `ml.py` uses global feature importance and says `method: importances`. These are not SHAP values | Install `shap==0.46.0` |
| Containment | The vendor command is written, never sent. No "verified on the device" state | Device credentials, a client per vendor, a check afterwards |
| MTTR | Can be recorded by a later update, but no demo step performs a recovery | A recovery step that sends `remediated` with its time |
| Storage | GRC, Blue and the event store keep data in memory. A restart clears it, tested | A database |
| Two event paths | `EventStore` keeps every event and a list of rejected ones. GRC keeps the newest version per record, also refuses unknown assets, and does not store rejected events | One shared store |
| Asset data | GRC serves fixed seed profiles. Nobody checks how old `updated_at` is | A maximum age and a warning |
| Identity | Approver names and roles are recorded as typed. The requester can also approve their own request | Login, roles, a two-person rule |
| Control effect | 40% for having one control plus 50% for the containment are assumptions. Two different containments reach 100%, which is too optimistic | Values from control tests, and a cap below 100% |
| RPO | Checked against backup age only if someone supplies it. The demo has no backup data | A backup system feed |
| n8n | Not part of the scripted demo. It does not know who the approver is. | Login |
| Red container | Health check only. The demo script runs the agent | A Red service API |
| AI cost | Token counts and cost are estimates from list prices | Log the usage the provider returns |
| E02 | No firewall-evasion step | See `REQUIREMENTS_STATUS.md` |
