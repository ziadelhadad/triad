#!/usr/bin/env bash
# One-command live Purple demo: bring up NileCart, run the real Red chain against it, then feed
# NileCart's access log through the Blue pipeline and show the correlated alert.
# Prereq: docker compose; Python deps (httpx, fastapi) for the local runners.
set -euo pipefail
cd "$(dirname "$0")/.."
RUN_ID="EXR-$(date +%Y%m%d)-$(tr -dc A-Z0-9 </dev/urandom | head -c4)"
echo "== exercise_run_id: $RUN_ID =="

echo "== [1/3] starting NileCart target =="
docker compose up -d --build nilecart
until curl -sf http://127.0.0.1:8020/health >/dev/null; do sleep 1; done
echo "   NileCart healthy on 127.0.0.1:8020"

echo "== [2/3] Red: live attack chain =="
PYTHONPATH=red/app python3 -m triad_red.live_chain http://127.0.0.1:8020 "$RUN_ID"

echo "== [3/3] Blue: ingest target log + detect =="
docker compose logs --no-log-prefix nilecart 2>/dev/null \
  | PYTHONPATH=blue/app python3 -c '
import json, sys
from triad_blue.parsers import parse_web_access
from triad_blue.detect import Detector
evs=[]
for ln in sys.stdin:
    ln=ln.strip()
    if not ln.startswith("{"): continue
    try: r=json.loads(ln)
    except Exception: continue
    if r.get("source_type")=="web": evs.append(parse_web_access(r))
print(f"ingested {len(evs)} web events")
for a in Detector().detect(evs):
    print(f"ALERT {a.rule_id} [{a.severity}] {a.technique_id} conf={a.confidence}: {a.explanation[\"summary\"]}")
'
echo "== demo complete. Stop with: docker compose down =="
