#!/usr/bin/env python3
"""Cross-platform live Purple demo: Red attacks NileCart, Blue detects it, GRC's dashboard moves.

  1. Red runs the real attack chain against NileCart and sends the verified finding to GRC.
  2. Blue ingests NileCart's access log for this run and raises the correlated alert.
  3. A named human approves containment (the web shop is protected), Blue sends the incident to GRC,
     and the residual risk drops. Containment is emulated: the vendor command is printed, not run.

    docker compose up -d --build
    python scripts/demo_live.py            # asks for the approver's name
    python scripts/demo_live.py --llm      # also run the chatbot prompt-injection chain

GRC keeps events in memory. Before a repeat run: docker compose restart grc-api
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
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load_dotenv(path: pathlib.Path) -> None:
    """Load KEY=VALUE lines from this project's .env so the demo uses the project's own settings when
    launched directly (e.g. demo.ps1 live), not only inside docker compose. This project's .env WINS
    over any pre-existing shell variable: a stale `LLM_MODEL=llama3:latest` left in the shell from
    another (e.g. Ollama) project must not shadow this project's LLM_MODEL. Empty values are skipped
    (a blank `LLM_API_KEY=` line can't clear a real key), and the first non-empty value for a key in
    the file wins. The user's own OS environment variables are not modified — only this process's.
    The key value is never printed."""
    try:
        # utf-8-sig strips a BOM, which Windows editors (Notepad) often add and which would
        # otherwise corrupt the first key name.
        text = path.read_text(encoding="utf-8-sig")
    except OSError:
        return
    seen: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and value and key not in seen:
            os.environ[key] = value  # .env overrides any stale shell value for this process
            seen.add(key)


import os  # noqa: E402

_load_dotenv(ROOT / ".env")
sys.path.insert(0, str(ROOT / "red/app"))
sys.path.insert(0, str(ROOT / "blue/app"))
sys.path.insert(0, str(ROOT / "grc/app"))
sys.path.insert(0, str(ROOT / "integration"))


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


def _run_logs(run_id: str, wait_s: float = 5.0) -> list[dict]:
    """This run's web records only, so an earlier run never inflates the detection."""
    deadline = time.time() + wait_s
    while True:
        recs = [r for r in _nilecart_logs()
                if r.get("source_type") == "web" and r.get("exercise_run_id") == run_id]
        if recs or time.time() >= deadline:
            return recs
        time.sleep(0.5)


def _show_risk(label: str, row: dict) -> None:
    print(f"   GRC risk {row['asset_id']} {label}: residual {row['residual']} ({row['band']})")


def _print_finding(finding, as_json: bool) -> None:
    """Default: a short, defense-friendly line per step. --json: the full finding payload."""
    if as_json:
        print(json.dumps(finding.to_payload(), indent=2))
        return
    print(f"   {finding.title}")
    print(f"   finding {finding.finding_id} | {finding.target_asset} | {finding.cwe_id}")
    for s in finding.steps:
        mark = "OK" if s.verified else "XX"
        ev = (s.evidence or "")[:88]
        print(f"     [{mark}] step {s.step} {s.action} ({s.cwe_id}) "
              f"oracle={s.oracle}: {ev}")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="http://127.0.0.1:8020", help="NileCart base URL")
    ap.add_argument("--grc", default="http://127.0.0.1:8019", help="GRC API base URL")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--approver", default=None, help="who approves containment (asked if omitted)")
    ap.add_argument("--llm", action="store_true",
                    help="also run the chatbot prompt-injection chain (on by default; kept for compatibility)")
    ap.add_argument("--web-only", action="store_true",
                    help="run only the core web chain (skip the API and chatbot chains)")
    ap.add_argument("--json", action="store_true",
                    help="print each finding as full JSON (default: one concise line per step)")
    args = ap.parse_args(argv)
    run_id = args.run_id or _run_id()

    print(f"== exercise_run_id: {run_id} ==")
    for name, url in (("NileCart", args.base), ("GRC", args.grc)):
        if not _healthy(url):
            print(f"!! {name} is not responding at {url}.")
            print("   Start it first:  docker compose up -d --build")
            return 2
    print(f"   NileCart healthy on {args.base}, GRC healthy on {args.grc}")

    import httpx
    from triad_blue.detect import Detector
    from triad_blue.parsers import parse_web_access
    from triad_blue.soar import default_soar
    from triad_grc.aar import build_aar
    from triad_integration import live_demo
    from triad_red.api_chain import run_api_chain
    from triad_red.live_chain import run_live_chain
    from triad_red.workflow_chain import run_workflow_chain
    from triad_red.insecure_output_chain import run_insecure_output_chain
    from triad_red.mobile_chain import run_mobile_api_chain
    from triad_red.llm_chain import run_llm_chain
    from triad_red.planner import plan_attacks

    all_chains = {
        "web_exploitation": run_live_chain,
        "api_weaknesses": run_api_chain,
        "workflow_bypass": run_workflow_chain,
        "llm_prompt_injection": run_llm_chain,
        "insecure_llm_output": run_insecure_output_chain,
        "mobile_api_weaknesses": run_mobile_api_chain,
    }
    selected = ["web_exploitation"] if args.web_only else list(all_chains)

    from triad_red.planner import active_model
    print("== [0] Red planner (AI-driven; oracles still decide success) ==")
    plan = plan_attacks("AST-WEB-SHOP NileCart synthetic storefront", selected)
    _model = active_model()
    print(f"   planner provider: {plan['provider']}"
          f"{f' (model {_model})' if _model else ''} "
          f"({'model plan' if plan['used_model'] else 'offline heuristic'})")
    if not plan["used_model"]:
        print(f"   note: model not used -> {plan['reason']}")
    print(f"   prioritised: {', '.join(plan['prioritised_vectors'])}")
    print(f"   rationale: {plan['rationale']}")
    chains = [all_chains[name] for name in plan["prioritised_vectors"]]

    with httpx.Client(base_url=args.grc, timeout=10.0) as grc:
        web = None
        started = time.time()
        warned_assets: set[str] = set()
        verified_count = 0
        for i, chain in enumerate(chains, 1):
            print(f"== [{i}/{len(chains)}] Red: {chain.__name__} ==")
            finding = chain(args.base, run_id)
            _print_finding(finding, as_json=args.json)
            print(f"   exploit_status = {finding.exploit_status}")
            if not finding.verified:
                # One chain failing (e.g. leftover state) must not abort the whole demo.
                print("!! Chain not verified, so nothing is sent to GRC; continuing with the rest.")
                continue
            row = live_demo.risk_row(grc, finding.target_asset)
            # Only warn about a stale GRC the FIRST time we touch an asset; later chains of this
            # same run legitimately find their own findings already there.
            if row["findings"] and finding.target_asset not in warned_assets:
                print("!! GRC still holds findings for this asset from an earlier run; "
                      "for a clean before/after, run: docker compose restart nilecart grc-api")
            warned_assets.add(finding.target_asset)
            _show_risk("before", row)
            event = finding.to_event()
            try:
                live_demo.warn_if_not_stored(live_demo.publish(grc, "findings", event))
            except live_demo.GRCRejected as e:
                print(f"!! GRC rejected the finding: {e}; continuing with the rest.")
                continue
            verified_count += 1
            _show_risk("after finding", live_demo.risk_row(grc, finding.target_asset))
            last_payload = event["payload"]
            if event["payload"].get("domain") == "web_session":
                web = web or event["payload"]
        if verified_count == 0:
            print("!! No chain verified. Try a clean state:  docker compose restart nilecart grc-api")
            return 1
        # Prefer the web finding for the incident; fall back to any verified finding.
        web = web or last_payload
        print(f"   Refresh {args.grc}/dashboard to show the raised risk.")

        print("== [2/3] Blue: ingest target log + detect ==")
        events = [parse_web_access(r) for r in _run_logs(run_id)]
        print(f"   ingested {len(events)} web events for {run_id}")
        alerts = Detector().detect(events)
        for a in alerts:
            print(f"   ALERT {a.rule_id} [{a.severity}] {a.technique_id} "
                  f"conf={a.confidence}: {a.explanation['summary']}")
        if not alerts:
            print("!! Blue raised no alert.")
            return 1
        detected = time.time()

        from triad_blue.triage import triage_alert
        tri = triage_alert(alerts[0])
        print(f"   AI triage ({tri['provider']}"
              f"{'/model' if tri['used_model'] else '/offline'}): "
              f"{tri['priority']} — {tri['summary']}")
        if not tri["used_model"] and tri.get("reason", "ok") != "ok":
            print(f"   note: model not used -> {tri['reason']}")
        print(f"      ATT&CK: {tri['mitre']['technique_id']} {tri['mitre']['technique']} "
              f"({tri['mitre']['tactic']})")
        print(f"      recommended: {tri['recommended_action']}")

        print("== [3/3] Blue SOAR: contain with human approval, then GRC closes the loop ==")
        alert, asset = alerts[0], live_demo.asset_profile(grc, web["target_asset"])
        soar = default_soar()
        result = live_demo.contain(soar, alert, asset, args.approver)
        if result.status == "pending_approval":
            print(f"   block_ip {alert.src_ip}: {result.reason}")
            if sys.stdin.isatty():
                name = input("   Approver name (Enter = leave pending): ").strip()
                if name:
                    result = live_demo.contain(soar, alert, asset, name)
        print(f"   SOAR {result.status} via {result.vendor}"
              + (f", approved by {result.approved_by}" if result.approved_by else ""))
        if result.command:
            print(f"   emulated command: {result.command}")
        incident = live_demo.build_incident_event(alert, web, result, mttd_sec=detected - started,
                                                  mttc_sec=time.time() - started)
        try:
            live_demo.warn_if_not_stored(live_demo.publish(grc, "incidents", incident))
        except live_demo.GRCRejected as e:
            print(f"!! {e}")
            return 1
        _show_risk("after incident", live_demo.risk_row(grc, web["target_asset"]))
        aar = build_aar(incident, standards=["GDPR", "PDPL"])
        print(f"   AAR {aar.incident_id}: GDPR notification deadline "
              f"{aar.notification_deadlines['GDPR']}")
        print(f"   Refresh {args.grc}/dashboard to show the result.")
    print("== demo complete. Stop with: docker compose down ==")
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
