from red.app.triad_red.reflection import Context, classify, payload_for


def test_classify_contexts():
    assert classify("<p>hello MARK world</p>", "MARK") == Context.HTML_TEXT
    assert classify('<input value="MARK">', "MARK") == Context.DOUBLE_QUOTED_ATTR
    assert classify("<input value='MARK'>", "MARK") == Context.SINGLE_QUOTED_ATTR
    assert classify("<script>var x='MARK'</script>", "MARK") == Context.SCRIPT_STRING
    assert classify("<p>no marker here</p>", "MARK") == Context.UNKNOWN


def test_payload_breakouts_differ():
    cb = "fetch('/cb')"
    assert payload_for(Context.DOUBLE_QUOTED_ATTR, cb).startswith('"><script>')
    assert payload_for(Context.SINGLE_QUOTED_ATTR, cb).startswith("'><script>")
    assert payload_for(Context.SCRIPT_STRING, cb).startswith("';")
