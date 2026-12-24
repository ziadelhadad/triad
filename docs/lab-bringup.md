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
This starts NileCart, runs the real Red chain (XSS → SQLi → BOLA → negative-qty checkout, each
step proven by its oracle), then feeds NileCart's access log through the Blue pipeline and prints
the correlated critical T1190 alert — the GRC→Red→Blue→GRC loop against a live service.

## Telemetry sources (CNC 411) without EVE-NG
- **Web attacks**: NileCart emits JSON access logs → `parse_web_access` → web-exploitation detector.
- **Windows AD / Kerberos**: a Samba AD DC container produces real 4768/4769 events (kerberoast).
- **Linux auth**: container `auth.log` (SSH brute force, sudo) → `parse_linux_auth`.
- **Firewall**: an emulator container emits FortiGate/Cisco ASA formatted lines → their parsers.
These container log formats are byte-identical to the vendors', so the parsers are production-shaped.

## Safety
The `targets` network is `internal: true` — no route off-host. The Red allowlist
(`RED_TARGET_ALLOWLIST`) is enforced in-process before any request leaves. Synthetic data only.
