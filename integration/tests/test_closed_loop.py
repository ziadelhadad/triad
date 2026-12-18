from triad_integration.closed_loop import run_closed_loop


def test_evaded_variant_fails_safe_no_auto_containment():
    r = run_closed_loop("kerberoast_aes")
    assert not r.auto_contained          # evaded signature must NOT auto-contain
    assert r.fail_safe
    # GRC acknowledges the exposure rather than hiding it
    assert r.residual_after >= r.residual_before


def test_all_evasions_are_safe():
    for v in ("kerberoast_aes", "password_spray_slow", "dns_tunnel_padded"):
        r = run_closed_loop(v)
        assert r.fail_safe and not r.auto_contained
