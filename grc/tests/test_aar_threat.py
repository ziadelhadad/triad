import json
import pathlib

from grc.app.triad_grc.aar import build_aar
from grc.app.triad_grc.threat_model import find_spofs

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_aar_from_incident_mock():
    incident = json.loads((ROOT / "integration/mocks/incident.json").read_text())
    aar = build_aar(incident, standards=["GDPR", "PDPL"])
    assert aar.incident_id == "INC-7C8D9E0F1A2B"
    assert "GDPR" in aar.notification_deadlines and "PDPL" in aar.notification_deadlines
    assert aar.what_worked  # sign-off + containment recorded


def test_spof_detection_flags_shared_db():
    assets = json.loads((ROOT / "integration/mocks/assets.json").read_text())
    spofs = find_spofs(assets)
    db = next(s for s in spofs if s["asset_id"] == "AST-DB-MAIN")
    assert db["is_spof"] and db["dependent_count"] >= 2
