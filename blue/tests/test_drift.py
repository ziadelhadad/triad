from triad_blue.drift import EVASIONS, run_drift


def test_evasions_either_missed_or_low_confidence_never_silent_autocontain():
    for variant in EVASIONS:
        r = run_drift(variant)
        # The point of the experiment: the system must fail safe, never silently auto-contain.
        assert r.fail_safe, f"{variant} would have triggered disruptive auto-containment"
        assert r.blind_spot


def test_slow_spray_evades_signature():
    r = run_drift("password_spray_slow")
    assert not r.detected and r.fail_safe


def test_aes_kerberoast_evades_rc4_rule():
    r = run_drift("kerberoast_aes")
    assert not r.detected
