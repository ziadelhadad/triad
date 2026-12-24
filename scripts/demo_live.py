#!/usr/bin/env python3
"""Cross-platform live Purple demo (B-INT, Red live chain, Blue web detection).

Runs the real Red attack chain against a running NileCart, then feeds NileCart's access log through
the Blue pipeline and prints the correlated alert. Pure Python + stdlib, so it runs the same on
Windows PowerShell, macOS and Linux — no bash. NileCart must already be up (see --help).

    # 1) start the target:   docker compose up -d --build nilecart
    # 2) run the demo:        python scripts/demo_live.py
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import random
import string
import subprocess
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "red/app"))
sys.path.insert(0, str(ROOT / "blue/app"))


def _run_id() -> str:
    today = dt.datetime.now().strftime("%Y%m%d")
    return "EXR-" + today + "-" + "".join(random.choices(string.ascii_uppercase + string.digits, k=4))


def _healthy(base: str) -> bool:
    try:
        with urllib.request.urlopen(base + "/health", timeout=3) as r:
            return r.status == 200
    except Exception:
        return False


def _nilecart_logs() -> list[dict]:
    """Pull NileCart's JSON access log out of the container logs."""
    try:
        out = subprocess.run(["docker", "compose", "logs", "--no-log-prefix", "nilecart"],
                             cwd=ROOT, capture_output=True, text=True, timeout=30).stdout
    except Exception as e:  # noqa: BLE001
        print(f"   (could not read docker logs: {e})")
        return []
    recs = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            recs.append(json.loads(line))
        except Exception:  # noqa: BLE001
            pass
    return recs


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="http://127.0.0.1:8020", help="NileCart base URL")
    ap.add_argument("--run-id", default=None)
    args = ap.parse_args(argv)
    run_id = args.run_id or _run_id()

    print(f"== exercise_run_id: {run_id} ==")
    if not _healthy(args.base):
        print(f"!! NileCart is not responding at {args.base}.")
        print("   Start it first:  docker compose up -d --build nilecart")
        return 2
    print(f"   NileCart healthy on {args.base}")

    print("== [1/2] Red: live attack chain ==")
    from triad_red.live_chain import main as red_main  # noqa: E402
    red_main([args.base, run_id])

    print("== [2/2] Blue: ingest target log + detect ==")
    from triad_blue.detect import Detector  # noqa: E402
    from triad_blue.parsers import parse_web_access  # noqa: E402
    events = [parse_web_access(r) for r in _nilecart_logs() if r.get("source_type") == "web"]
    print(f"   ingested {len(events)} web events")
    for a in Detector().detect(events):
        print(f"   ALERT {a.rule_id} [{a.severity}] {a.technique_id} "
              f"conf={a.confidence}: {a.explanation['summary']}")
    print("== demo complete. Stop with: docker compose down ==")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
