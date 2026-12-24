#!/usr/bin/env bash
# One-command live Purple demo: start NileCart and GRC, then run scripts/demo_live.py
# (Red attack -> GRC risk up -> Blue detection + approved containment -> GRC risk down).
# Prereq: docker compose; pip install -r red/requirements.txt -r blue/requirements.txt
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose up -d --build nilecart grc-api
for port in 8020 8019; do
  until curl -sf "http://127.0.0.1:$port/health" >/dev/null; do sleep 1; done
done
exec python3 scripts/demo_live.py "$@"
