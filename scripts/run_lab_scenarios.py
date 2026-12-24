#!/usr/bin/env python3
"""One-shot runner for the three required multi-stage lab scenarios (B-SIM-01).

Generates vendor-format telemetry (FortiGate/Cisco/Suricata/Windows/Linux/auditd), normalizes it
through the Blue parsers, runs the detector, and prints the alerts with their MITRE ATT&CK technique
IDs. Pure Python + standard library — runs the same on Windows PowerShell, macOS and Linux, and
needs no Docker and no bash. Use it to capture the CNC 411 demo evidence.

    python scripts/run_lab_scenarios.py
    python scripts/run_lab_scenarios.py --json      # machine-readable
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "blue/app"))

from triad_blue.detect import Detector  # noqa: E402
from triad_blue.parsers import (parse_auditd, parse_cisco_asa, parse_fortigate,  # noqa: E402
                                parse_linux_auth, parse_suricata, parse_windows)

_PARSERS = {"suricata": parse_suricata, "fortigate": parse_fortigate, "cisco_asa": parse_cisco_asa,
            "windows": parse_windows, "linux_auth": parse_linux_auth, "auditd": parse_auditd}

_SCENARIOS = {
    "S1_network": "S1 — Network: ARP poisoning + DNS tunnelling",
    "S2_windows_ad": "S2 — Windows/AD: password spraying -> Kerberoasting",
    "S3_linux": "S3 — Linux: SSH brute force -> sudo abuse -> cron persistence",
}


def _load_generator():
    spec = importlib.util.spec_from_file_location(
        "lab_gen", ROOT / "targets/lab/telemetry/generate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _events(records):
    return [_PARSERS[r["source"]](r["data"]) for r in records]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Run the three lab scenarios and print detections.")
    ap.add_argument("--run-id", default="EXR-LAB-DEMO")
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = ap.parse_args(argv)

    gen = _load_generator()
    data = gen.generate_all(args.run_id)
    det = Detector()
    out = {"exercise_run_id": data["exercise_run_id"], "scenarios": []}
    all_ok = True

    for key, title in _SCENARIOS.items():
        events = _events(data[key])
        alerts = det.detect(events)
        techniques = sorted({a.technique_id for a in alerts})
        out["scenarios"].append({
            "scenario": key, "title": title, "events": len(events),
            "alerts": [{"rule_id": a.rule_id, "severity": a.severity, "technique_id": a.technique_id,
                        "confidence": a.confidence, "summary": a.explanation["summary"]}
                       for a in alerts],
            "techniques": techniques})
        if not alerts:
            all_ok = False

    if args.json:
        print(json.dumps(out, indent=2))
        return 0 if all_ok else 1

    print(f"== exercise_run_id: {out['exercise_run_id']} ==\n")
    for sc in out["scenarios"]:
        print(f"{sc['title']}")
        print(f"  ingested {sc['events']} normalized events")
        if not sc["alerts"]:
            print("  !! NO ALERTS")
            continue
        for a in sc["alerts"]:
            print(f"  ALERT {a['rule_id']} [{a['severity']}] {a['technique_id']} "
                  f"conf={a['confidence']}: {a['summary']}")
        print()
    print("All three scenarios detected." if all_ok else "SOME SCENARIOS RAISED NO ALERT.")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
