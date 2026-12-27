# Defense questions and short answers

**Does the Blue container do real work?**
Yes. On port 8011 it detects attacks with rules, triages an alert and runs the approval gate. The full demo script calls the same code directly.

**Is machine learning used live?**
No. Rules drive the live demo. We trained and tested ML separately, because it may have learned patterns of our own generator.

**Are your explanations SHAP?**
For the offline ML results, yes. Live alerts come from rules, and their weights are fixed values we set. If SHAP is not installed, the code uses feature importance and names it that way.

**Why 0.4 in the report and 0.5 in the code?**
0.5 is the default in `predict()`. 0.4 had the best F1 in the evaluation. At 0.5 we miss 11 of 113 attacks, at 0.4 we miss 9. Neither gives false alarms on this data.

**You chose the threshold on the test data. Is that a mistake?**
It makes the score slightly optimistic, and the report says so. We repeated it with training data only: F1 is 0.949 instead of 0.959. Run `PYTHONPATH=blue/app python blue/datasets/check_threshold_choice.py`.

**Does the model cheat with the exercise run ID?**
No. With the right, a missing or a wrong ID, all 200 test windows give the same features and answers. That does not remove the other bias: the data is synthetic.

**Did you really block the attacker?**
No. The system wrote the firewall command after a person approved. Nothing was sent. The result says `simulated: true`.

**Why does the risk fall from 25 to 2.5?**
25 × (1 − 0.9). The 0.9 is 40% for having one control plus 50% for this containment. Both are our assumptions, and generous ones. Repeating the same control does not lower it again.

**What if the remaining risk is exactly 0?**
It shows Low. We found and fixed a bug here: Python treats 0 as empty, so the old code used the starting risk.

**RPO is 0. Is that an error?**
No. It means no data loss is allowed. "Not set" is different and is reported as a violation. RPO is a target. It is only proven if we compare it with the age of the last backup.

**What are MTTD, MTTC and MTTR?**
Time to detect, to contain and to recover. MTTR is empty because the demo has no recovery step. Empty is not zero.

**What if the same message arrives twice, or late?**
A repeated `event_id` is ignored. An older version of a record does not replace a newer one, and GRC answers `stale: true`. Both reply with HTTP 200, so clients must read `accepted`.

**What if GRC is down?**
Blue treats the asset as protected, so a person must decide. The dashboard keeps the old data and says when it is from.

**What happens when you restart?**
Findings and incidents are lost, because they are in memory. We chose this so each demo starts clean. A real system needs a database.

**Can anyone type "CISO" and approve a risk?**
Yes, in this version. We check that a name and an allowed role are given, and we keep an audit trail. There is no login.

**Is the dashboard streaming?**
No. It asks the API again about 3 seconds after each refresh.

**Are M01 to M12 the official numbers?**
We did not have the official list. It is our own mapping, and the SRS says so.

**Are the AI costs measured?**
No, they are estimates from list prices. Local running times are measured.

**What is not finished?**
E02 (adapting to a web firewall) is not built. E01 is partly done. See `REQUIREMENTS_STATUS.md`.
