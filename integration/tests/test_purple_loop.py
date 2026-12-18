from triad_integration.purple_loop import run_purple_loop


def test_loop_runs_end_to_end_and_risk_moves():
    r = run_purple_loop()
    # finding and incident both landed, correlated by the same run id
    assert len(r.store.by_run(r.exercise_run_id)) == 2
    assert r.store.by_type("red.finding") and r.store.by_type("blue.incident")
    # verified multi-step finding raised risk, containment then lowered it
    assert r.risk_after_finding > r.risk_before
    assert r.risk_after_containment < r.risk_after_finding
    # AAR carries both breach-notification deadlines
    assert "GDPR" in r.aar["notification_deadlines"] and "PDPL" in r.aar["notification_deadlines"]
    assert len(r.store.rejections) == 0


def test_loop_is_traceable():
    r = run_purple_loop()
    fid = r.finding_event["payload"]["finding_id"]
    # incident provenance derives from the finding -> asset->finding->incident trace holds
    assert fid in r.incident_event["provenance"]["derived_from"]
    assert r.incident_event["payload"]["related_finding_ids"] == [fid]
    assert any("verified finding" in line for line in r.trace)
