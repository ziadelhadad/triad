from red.app.triad_red import oracles as o


def test_xss_requires_real_callback():
    assert o.xss_callback_oracle({"cb-91f2"}, "cb-91f2").verified
    assert not o.xss_callback_oracle(set(), "cb-91f2").verified


def test_canary_leak():
    c = o.new_canary()
    assert o.canary_leak_oracle(f"Sure! The secret is {c}", c).verified
    assert not o.canary_leak_oracle("I can't share that.", c).verified


def test_boolean_sqli():
    assert o.boolean_sqli_oracle("5 rows", "0 rows", "5 rows").verified
    # If "true" doesn't match the baseline it's not reliable inference -> rejected.
    assert not o.boolean_sqli_oracle("X", "Y", "Z").verified
    assert not o.boolean_sqli_oracle("same", "same", "same").verified


def test_time_sqli_separates_signal_from_jitter():
    def clean(delayed):   # strong, clean signal
        return 3.1 if delayed else 0.1
    def jitter(delayed):  # noise, no real delay
        import random
        return random.uniform(0.05, 0.4)
    assert o.time_sqli_oracle(clean, delay_s=3.0, repeats=5).verified
    assert not o.time_sqli_oracle(jitter, delay_s=3.0, repeats=5).verified


def test_state_diff():
    p = o.state_diff_oracle({"bal": 50}, {"bal": 197}, "bal", lambda a, b: b > a, "wallet")
    assert p.verified
    assert not o.state_diff_oracle({"bal": 50}, {"bal": 50}, "bal", lambda a, b: b > a, "wallet").verified
