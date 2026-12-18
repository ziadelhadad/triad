from blue.app.triad_blue.soar import default_soar

EXPL = {"summary": "x", "evidence": [{"source": "s", "detail": "d"}]}


def test_block_ip_executes_on_fortigate():
    soar = default_soar()
    r = soar.act(action="block_ip", target="10.50.66.6", vendor="fortigate",
                 asset_tier=1, protected=False, explanation=EXPL)
    assert r.status == "executed" and "firewall/address" in r.command
    assert soar.audit[-1]["explanation"] == EXPL


def test_high_impact_on_protected_asset_needs_approval():
    soar = default_soar()
    r = soar.act(action="isolate_host", target="DC01", vendor="nftables",
                 asset_tier=1, protected=True, explanation=EXPL)
    assert r.status == "pending_approval"
    # with approver it proceeds
    r2 = soar.act(action="isolate_host", target="DC01", vendor="nftables",
                  asset_tier=1, protected=True, explanation=EXPL, approver="habiba")
    assert r2.status == "executed" and r2.approved_by == "habiba"


def test_disable_account_routed_to_ad_not_firewall():
    soar = default_soar()
    bad = soar.act(action="disable_account", target="svc_sql", vendor="fortigate",
                   asset_tier=3, protected=False, explanation=EXPL)
    assert bad.status == "skipped"
    ok = soar.act(action="disable_account", target="svc_sql", vendor="samba_ad",
                  asset_tier=3, protected=False, explanation=EXPL, approver="habiba")
    assert ok.status == "executed" and "samba-tool" in ok.command
