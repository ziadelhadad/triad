# Lab bring-up guide

Everything runs from `docker-compose.yml`. No EVE-NG (see ADR-0001); Docker provides all required
telemetry and targets.

## Profiles
| Profile | Brings up | Use |
|---|---|---|
| *(default)* | grc-api, red-agent, blue-pipeline, juice-shop, **nilecart** | core services + web targets |
| `llm` | + ollama | local LLM provider for the Red planner / NileCart chatbot |
| `glue` | + n8n | webhook/approval/alert automation (glue only) |

## Quick start
```bash
cp .env.example .env            # set LLM_PROVIDER/keys if using a cloud model (optional)
docker compose up -d --build    # core + targets
docker compose ps               # all healthy?
```
Published on the host: GRC API `:8019`, Red `:8018`, Blue `:8011`, Juice Shop `:3000`,
NileCart `:8020`, n8n `:5678` (glue profile).

## Live Purple demo (defense script)
```bash
./scripts/demo_live.sh
```
This starts NileCart and GRC and then:
1. **LLM planner** (`[0/3]`) — the Red agent asks the configured model (Groq by default; put the key
   in `.env` as `LLM_API_KEY=...`) to prioritise attack vectors. The line prints the provider, so it
   doubles as a one-line proof the Groq key works. With no key it falls back to a deterministic plan.
2. **Three oracle-verified Red chains** run in the planner's order and each finding is sent to GRC:
   - **web** (`live_chain`): XSS → SQLi → BOLA → negative-qty checkout
   - **api** (`api_chain`): SSRF → mass-assignment privilege escalation → CORS → clickjacking
   - **llm** (`llm_chain`): indirect prompt injection → secret leak → internal access → BOLA
3. **Blue** — NileCart's access log is fed through the Blue pipeline; the correlated critical T1190
   alert is printed and a human approves the (emulated) containment, which is sent to GRC.

Watch the risk move on http://127.0.0.1:8019/dashboard. Flag `--web-only` runs just the web chain
(skipping api + llm). GRC keeps events in memory: run
`docker compose restart grc-api` before each repeat run.

## Telemetry sources (CNC 411) without EVE-NG
- **Web attacks**: NileCart emits JSON access logs → `parse_web_access` → web-exploitation detector.
- **Windows AD / Kerberos**: a Samba AD DC container produces real 4768/4769 events (kerberoast).
- **Linux auth**: container `auth.log` (SSH brute force, sudo) → `parse_linux_auth`.
- **Firewall**: an emulator container emits FortiGate/Cisco ASA formatted lines → their parsers.
These container log formats follow the vendors' own layout, so the parsers are production-shaped. The
live `lab` profile (Samba AD, Linux host, firewall emulator) is wired in compose but was not run for
the submitted results; the detectors are exercised on the generator's output, which is identical in
format (`scripts/run_lab_scenarios.py`).

## Running it on Windows PowerShell (no bash)
Every demo has a pure-Python entry point and a PowerShell launcher, so nothing needs a bash shell:

```powershell
# full Docker lab (Samba AD + firewall/telemetry):
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 labup

# the three required scenarios, printed with their ATT&CK IDs (pure Python, no Docker needed):
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 lab
#   == exercise_run_id: EXR-LAB-DEMO ==
#   S1 ... ALERT RULE-ARPSPOOF-01 [high] T1557.002 ; ANOM-DNS-ENTROPY-01 [high] T1071.004
#   S2 ... ALERT RULE-PWSPRAY-01 [high] T1110.003 ; RULE-KERBEROAST-01 [high] T1558.003
#   S3 ... ALERT RULE-SSH-BRUTE-01 [medium] T1110.001 ; RULE-LINPRIVESC-01 [critical] T1053.003

# the live Purple demo (start NileCart and GRC first; add --llm for the chatbot attack):
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 up
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 live
```

Direct Python equivalents (any OS): `python scripts/run_lab_scenarios.py` and
`python scripts/demo_live.py`. The `lab` scenario runner is the evidence for B-SIM-01 and is what to
screen-record for the CNC 411 demo video.

## Safety
The `targets` network is `internal: true` — no route off-host. The Red allowlist
(`RED_TARGET_ALLOWLIST`) is enforced in-process before any request leaves. Synthetic data only.
