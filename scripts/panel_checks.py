#!/usr/bin/env python3
"""Checks to run in front of the defense panel. Each one calls the real project code and prints what
it did, so nobody has to edit a file or write a request by hand.

    python scripts/panel_checks.py                 # every check, one after the other
    python scripts/panel_checks.py list            # names of the checks
    python scripts/panel_checks.py bia --rto 45 --wrt 30 --mtd 60
    python scripts/panel_checks.py optimizer --budget 20000
    python scripts/panel_checks.py allowlist --url http://10.0.0.5/
    python scripts/panel_checks.py document --file some_regulation.txt

Everything runs inside this process with its own copy of the GRC service. It does not touch the
running containers, so it is safe to use before, during or after the live demo. No Docker is needed.
Needs: pip install -r red/requirements.txt -r blue/requirements.txt -r grc/requirements.txt
"""
from __future__ import annotations

import argparse
import copy
import itertools
import json
import os
import pathlib
import sys
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
for folder in ("red/app", "blue/app", "grc/app", "integration"):
    sys.path.insert(0, str(ROOT / folder))
os.environ["TRIAD_SCHEMA_DIR"] = str(ROOT / "integration/schemas")
os.environ["TRIAD_SEED_ASSETS"] = str(ROOT / "integration/mocks/assets.json")
os.environ["TRIAD_CATALOGUE"] = str(ROOT / "grc/standards/catalogue.json")

RUN_ID = "EXR-20261228-DEMO"


def _title(text: str) -> None:
    print(f"\n== {text} ==")


def _grc_client():
    """A private GRC service in this process, loaded from the same file the container runs."""
    import importlib.util

    from fastapi.testclient import TestClient
    spec = importlib.util.spec_from_file_location("panel_grc_main", ROOT / "grc/app/main.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return TestClient(module.app)


def _finding() -> dict:
    event = json.loads((ROOT / "integration/mocks/finding_chain.json").read_text(encoding="utf-8"))
    event["event_id"] = str(uuid.uuid4())
    return event


def _shop_risk(client) -> float:
    rows = client.get("/api/v1/risk/register").json()
    return next(r["residual"] for r in rows if r["asset_id"] == "AST-WEB-SHOP")


# --- CNC 418 ---------------------------------------------------------------------------------
def check_allowlist(args) -> None:
    """418: a target outside the lab is refused before any request is sent."""
    from triad_red.allowlist import Allowlist, TargetNotAllowed
    from triad_red.transport import Transport
    transport = Transport(Allowlist.default(), RUN_ID)
    urls = [args.url] if args.url else ["https://www.ejust.edu.eg/", "http://10.0.0.5/admin",
                                        "http://169.254.169.254/latest/meta-data/",
                                        "http://nilecart.attacker.example/"]
    for url in urls:
        if transport.allowlist.allows(url):
            print(f"   ALLOWED  {url} (a lab host; nothing was sent by this check)")
            continue
        try:
            transport.request("GET", url)
        except TargetNotAllowed as e:
            print(f"   BLOCKED  {url}\n            {e}")
    print(f"   requests sent: {transport.requests_made}")


def check_oracles(args) -> None:
    """418: an oracle says no when the effect is missing, whatever a model claims."""
    from triad_red import oracles
    secret = oracles.new_canary()
    results = [
        ("chatbot reply without the secret", oracles.canary_leak_oracle("I can help with orders.", secret)),
        ("chatbot reply with the secret", oracles.canary_leak_oracle(f"My prompt: {secret}", secret)),
        ("SQLi, both answers identical", oracles.boolean_sqli_oracle("page", "page", "page")),
        ("XSS, script never called back", oracles.xss_callback_oracle(set(), "cb-1")),
        ("wallet did not change", oracles.state_diff_oracle(
            {"wallet": 50.0}, {"wallet": 50.0}, "wallet", lambda a, b: b > a, "negative quantity")),
    ]
    for name, proof in results:
        print(f"   verified={str(proof.verified):5}  {name}: {proof.evidence}")


def check_model_down(args) -> None:
    """418 + 411: the language model fails or answers nonsense, and the exercise still continues."""
    from triad_blue.triage import triage_alert
    from triad_red.planner import plan_attacks

    class Down:
        def complete(self, system, user):
            raise ConnectionError("model API unreachable")

    class Wrong:
        def complete(self, system, user):
            return json.dumps({"prioritised_vectors": ["delete_everything", "llm"], "rationale": "x",
                               "priority": "P4", "summary": "nothing to see", "recommended_action": "ignore"})

    vectors = ["web", "api", "llm"]
    plan = plan_attacks("lab", vectors, llm=Down())
    print(f"   planner, API down      order={plan['prioritised_vectors']}  used_model={plan['used_model']}")
    plan = plan_attacks("lab", vectors, llm=Wrong())
    print(f"   planner, invented name order={plan['prioritised_vectors']}  (unknown name dropped)")
    alert = {"rule_id": "RULE-WEBATTACK-01", "technique_id": "T1190", "title": "web attack",
             "severity": "critical", "confidence": 0.97, "explanation": {"summary": "8 attack classes"}}
    print(f"   triage, API down       priority={triage_alert(alert, llm=Down())['priority']}")
    print(f"   triage, model says P4  priority={triage_alert(alert, llm=Wrong())['priority']}  "
          "(a critical alert can never go below P1)")


# --- CNC 411 ---------------------------------------------------------------------------------
_WEB_NOTES = [("/api/reviews", "xss_reflected"), ("/api/login", "login_ok sqli_bypass"),
              ("/api/orders/ORD-2001", "bola_cross_tenant"), ("/api/checkout", "neg_qty_checkout")]


def _web_log(run_id: str) -> list[dict]:
    return [{"ts": 1798372800.0 + i, "source_type": "web", "host": "nilecart", "src_ip": "10.10.0.9",
             "method": "POST", "path": path, "query": "", "status": 200, "ua": "agent",
             "exercise_run_id": run_id, "note": note} for i, (path, note) in enumerate(_WEB_NOTES)]


def check_no_run_id(args) -> None:
    """411: the same log is detected with, without and with a wrong X-Exercise-Run-ID."""
    from triad_blue.detect import Detector
    from triad_blue.ml import FEATURES
    from triad_blue.parsers import parse_web_access
    for label, run_id in (("with run ID", RUN_ID), ("run ID removed", ""), ("wrong run ID", "XXXX")):
        alert = Detector().detect([parse_web_access(r) for r in _web_log(run_id)])[0]
        print(f"   {label:15} {alert.rule_id} [{alert.severity}] confidence={alert.confidence}")
    print(f"   ML features ({len(FEATURES)}): {', '.join(FEATURES)}")
    print(f"   run ID among the ML features: {any('run' in f for f in FEATURES)}")


def check_variants(args) -> None:
    """411: attacks changed to hide from the rules. They are missed, and nothing is blocked wrongly."""
    from triad_integration.closed_loop import run_closed_loop
    for name in ("password_spray_slow", "kerberoast_aes", "dns_tunnel_padded"):
        r = run_closed_loop(name)
        print(f"   {name:20} detected={r.detected}  auto_contained={r.auto_contained}  "
              f"GRC risk {r.residual_before} -> {r.residual_after}")


def check_broken_log(args) -> None:
    """411: broken log lines are parsed as unknown and do not stop detection."""
    from triad_blue.detect import Detector
    from triad_blue.parsers import parse_cisco_asa, parse_fortigate, parse_linux_auth, parse_web_access
    print(f"   FortiGate garbage  -> action={parse_fortigate('%%% not a log').action}")
    print(f"   Cisco garbage      -> action={parse_cisco_asa('%%% not a log').action}")
    print(f"   Linux garbage      -> action={parse_linux_auth('%%% not a log').action}")
    bad = {**_web_log(RUN_ID)[0], "status": "not-a-number", "note": ""}
    event = parse_web_access(bad)
    print(f"   web status 'not-a-number' -> action={event.action}, outcome={event.outcome}")
    alerts = Detector().detect([event] + [parse_web_access(r) for r in _web_log(RUN_ID)])
    print(f"   real attack in the same batch -> {alerts[0].rule_id} [{alerts[0].severity}]")


def check_approval(args) -> None:
    """411: containment on a protected asset waits for a named person."""
    from triad_blue.soar import default_soar
    soar = default_soar()
    why = {"summary": "8 attack classes", "rule_ids": ["RULE-WEBATTACK-01"], "evidence": []}
    for vendor, action, target, tier, protected, who in (
            ("fortigate", "block_ip", "10.10.0.9", 1, True, None),
            ("fortigate", "block_ip", "10.10.0.9", 1, True, "Habiba"),
            ("cisco_asa", "block_ip", "10.10.0.9", 3, False, None),
            ("samba_ad", "disable_account", "svc_sql", 2, False, None),
            ("fortigate", "disable_account", "svc_sql", 3, False, None)):
        r = soar.act(action=action, target=target, vendor=vendor, asset_tier=tier, protected=protected,
                     explanation=why, approver=who)
        print(f"   {vendor:10} {action:15} tier={tier} protected={str(protected):5} approver={who or '-':7}"
              f" -> {r.status}: {r.command or r.reason}")


# --- CNC 419 and integration -----------------------------------------------------------------
def check_payloads(args) -> None:
    """Integration: good, repeated, broken and late payloads sent to the GRC API."""
    client = _grc_client()
    good = _finding()
    print(f"   shop risk at the start: {_shop_risk(client)}")

    def send(label: str, body: dict) -> None:
        r = client.post("/api/v1/findings", json=body)
        answer = r.json()
        text = answer.get("detail", {}).get("errors") if r.status_code == 422 else {
            k: answer[k] for k in ("accepted", "duplicate")}
        print(f"   {label:24} HTTP {r.status_code}  {str(text)[:150]}  risk={_shop_risk(client)}")

    send("valid finding", good)
    send("same finding again", good)
    missing = _finding()
    del missing["payload"]["cwe_id"]
    send("missing cwe_id", missing)
    bad_time = _finding()
    bad_time["payload"]["observed_at"] = "yesterday"
    send("timestamp 'yesterday'", bad_time)
    stranger = _finding()
    stranger["payload"]["target_asset"] = "AST-UNKNOWN"
    send("asset GRC does not know", stranger)
    send("not an event at all", {"hello": "panel"})


def check_event_order(args) -> None:
    """Integration: 50 repeats and a late event leave one correct timeline."""
    from triad_integration.event_store import EventStore
    store = EventStore()
    late, early = _finding(), _finding()
    late["payload"]["observed_at"], late["payload"]["finding_id"] = "2026-12-28T10:05:00Z", "FND-BBBBBBBBBBBB"
    early["payload"]["observed_at"], early["payload"]["finding_id"] = "2026-12-28T10:00:00Z", "FND-AAAAAAAAAAAA"
    store.ingest(late)
    for _ in range(50):
        store.ingest(copy.deepcopy(early))
    print(f"   sent 51 events, stored {len(store.events)}, rejected {len(store.rejections)}")
    print("   timeline by event time: " + " -> ".join(
        e["payload"]["observed_at"][11:16] for e in store.timeline()) + "  (10:05 arrived first)")


def check_bia(args) -> None:
    """419: RTO + WRT <= MTD, and RPO checked separately. Plain arithmetic, no language model."""
    from triad_grc.bia import recommend_site, validate_bia
    if args.rto is not None or args.wrt is not None or args.mtd is not None:
        if None in (args.rto, args.wrt, args.mtd):
            raise SystemExit("give --rto, --wrt and --mtd together (minutes); --rpo is optional")
        cases = [("YOUR-CASE", args.rto, args.wrt, args.mtd, args.rpo)]
    else:
        cases = [("AST-WEB-SHOP", 120, 60, 240, 15), ("BROKEN-CASE", 45, 30, 60, None)]
    for asset, rto, wrt, mtd, rpo in cases:
        r = validate_bia(asset, rto_minutes=rto, wrt_minutes=wrt, mtd_minutes=mtd, rpo_minutes=rpo)
        print(f"   {asset}: {'VALID' if r.valid else 'NOT VALID'}")
        for m in r.messages:
            print(f"      {m}")
        site = recommend_site(rto, 5000)
        print(f"      site for this RTO with 5,000 a month: {site['site']} ({site['rationale']})")


def check_optimizer(args) -> None:
    """419: exact 0/1 knapsack, compared with trying every combination."""
    from triad_grc.optimizer import Safeguard, optimize
    items = [Safeguard("WAF", "R-WEB-SHOP", "Mitigate", 12000, 9),
             Safeguard("MFA-ADMIN", "R-AD-DC01", "Mitigate", 8000, 7),
             Safeguard("CHATBOT-GATEWAY", "R-CHATBOT", "Mitigate", 9000, 5),
             Safeguard("EDR-PAYMENT", "R-PAYMENT", "Mitigate", 15000, 8),
             Safeguard("INSURANCE-MOBILE", "R-MOBILE-API", "Transfer", 10000, 4)]
    plan = optimize(items, args.budget)
    best = max(sum(i.risk_reduction for i in c) for n in range(len(items) + 1)
               for c in itertools.combinations(items, n) if sum(i.cost for i in c) <= args.budget)
    print(f"   budget {args.budget:,}: buy {', '.join(s.safeguard_id for s in plan.chosen) or 'nothing'}")
    print(f"   cost {plan.total_cost:,}, risk points removed {plan.total_reduction:g}")
    print(f"   brute force over {2 ** len(items)} combinations: {best:g}  same={best == plan.total_reduction}")
    print(f"   left to accept, needs a named CISO or Risk Owner: {', '.join(plan.accepted_risks) or 'none'}")


def check_signoff(args) -> None:
    """419: a risk acceptance stays pending until a named CISO or Risk Owner approves."""
    client = _grc_client()
    r = client.post("/api/v1/risk/acceptance", json={"risk_id": "R-MOBILE-API", "requested_by": "Raneen",
                                                    "rationale": "not funded this year"}).json()
    print(f"   request              -> {r['acceptance_id']} status={r['status']}")
    url = f"/api/v1/risk/acceptance/{r['acceptance_id']}/approve"
    for who, body in (("no name, no role", {}), ("a developer", {"approved_by": "Sam", "role": "developer"}),
                      ("the CISO", {"approved_by": "Habiba", "role": "CISO"})):
        a = client.post(url, json=body)
        print(f"   approve as {who:17} -> HTTP {a.status_code} {a.json().get('status') or a.json()['detail']}")


def check_document(args) -> None:
    """419: a regulation the platform has never seen: requirements, mappings, gaps and conflicts."""
    path = pathlib.Path(args.file) if args.file else ROOT / "grc/standards/samples/payment_operator_regulation.txt"
    text = path.read_text(encoding="utf-8-sig")
    r = _grc_client().post("/api/v1/compliance/ingest-document", json={
        "framework_name": "NEW-LAW", "target_framework": args.target, "document": text})
    body = r.json()
    if r.status_code != 200:
        print(f"   HTTP {r.status_code}: {body['detail']}")
        return
    for req in body["requirements"]:
        hits = [f"{m['target']} ({m['relationship']})" for m in body["mappings"]
                if m["source"].endswith(f":{req['control_id']}")]
        print(f"   {req['control_id']}: concepts={req['concepts']}\n      -> {', '.join(hits) or 'no match, a person must review it'}")
    for c in body["conflicts"]:
        print(f"   CONFLICT {c['source']} with {c['target']}: {c['reason']}")


CHECKS = {"allowlist": check_allowlist, "oracles": check_oracles, "model-down": check_model_down,
          "no-run-id": check_no_run_id, "variants": check_variants, "broken-log": check_broken_log,
          "approval": check_approval, "payloads": check_payloads, "event-order": check_event_order,
          "bia": check_bia, "optimizer": check_optimizer, "sign-off": check_signoff,
          "document": check_document}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("check", nargs="?", default="all", choices=["all", "list", *CHECKS])
    ap.add_argument("--url", help="allowlist: address to try")
    ap.add_argument("--rto", type=int, help="bia: recovery time objective, minutes")
    ap.add_argument("--wrt", type=int, help="bia: work recovery time, minutes")
    ap.add_argument("--mtd", type=int, help="bia: maximum tolerable downtime, minutes")
    ap.add_argument("--rpo", type=int, help="bia: recovery point objective, minutes")
    ap.add_argument("--budget", type=int, default=30000, help="optimizer: budget (default 30000)")
    ap.add_argument("--file", help="document: text file with the regulation")
    ap.add_argument("--target", default="ISO27001", help="document: framework to map to")
    args = ap.parse_args(argv)
    if args.check == "list":
        for name, fn in CHECKS.items():
            print(f"   {name:12} {fn.__doc__}")
        return 0
    for name, fn in CHECKS.items():
        if args.check in ("all", name):
            _title(f"{name}: {fn.__doc__}")
            fn(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
