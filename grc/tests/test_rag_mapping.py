import pathlib

from grc.app.triad_grc.mapping import MappingEngine
from grc.app.triad_grc.rag import ControlStore, extract_requirements

ROOT = pathlib.Path(__file__).resolve().parents[2]
CAT = ROOT / "grc/standards/catalogue.json"


def _store():
    return ControlStore.from_catalogue(CAT)


def test_catalogue_loads_all_frameworks():
    s = _store()
    assert {"ISO27001", "ISO42001", "PCI-DSS", "GDPR", "PDPL", "NIST-800-53"} <= s.frameworks()


def test_retrieve_finds_encryption_controls_cross_framework():
    s = _store()
    hits = s.retrieve("encrypt stored card data with strong cryptography", exclude_framework="PCI-DSS", k=3)
    keys = {c.key for c, _ in hits}
    # Should surface GDPR Art.32, ISO A.8.24 or NIST SC-13 — all about encryption.
    assert keys & {"GDPR:Art.32", "ISO27001:A.8.24", "NIST-800-53:SC-13"}


def test_mfa_maps_equivalent_across_frameworks():
    s = _store()
    eng = MappingEngine(s)
    iso_mfa = next(c for c in s.controls if c.key == "ISO27001:A.5.17")
    maps = eng.map_control(iso_mfa, "PCI-DSS")
    pci_mfa = [m for m in maps if m.target == "PCI-DSS:8.4"]
    assert pci_mfa and pci_mfa[0].relationship in {"equivalent", "overlapping"}
    assert "mfa" in pci_mfa[0].shared_concepts
    # rationale is concept-based, not keyword-based
    assert "not used as the basis" in pci_mfa[0].rationale


def test_many_to_many():
    s = _store()
    eng = MappingEngine(s)
    # logging concept appears in several frameworks -> one control maps to multiple
    iso_log = next(c for c in s.controls if c.key == "ISO27001:A.8.16")
    maps = eng.map_control(iso_log, "NIST-800-53")
    assert any(m.target == "NIST-800-53:AU-2" for m in maps)
    pci = eng.map_control(iso_log, "PCI-DSS")
    assert any(m.target == "PCI-DSS:10.2" for m in pci)


def test_conflict_gdpr_erasure_vs_pdpl_retention():
    s = _store()
    conflicts = MappingEngine(s).conflicts(["GDPR", "PDPL"])
    pair = {(c.source, c.target) for c in conflicts} | {(c.target, c.source) for c in conflicts}
    assert ("GDPR:Art.17", "PDPL:Art.18") in pair


def test_gap_detection():
    s = _store()
    eng = MappingEngine(s)
    # ISO42001 AI governance concepts have no counterpart in PCI-DSS
    gaps = eng.gaps("ISO42001", "PCI-DSS")
    assert any("ai_governance" in g["unmet_concepts"] for g in gaps)


def test_ingest_unseen_document_and_map():
    s = _store()
    eng = MappingEngine(s)
    doc = ("Article 5 The controller shall encrypt all personal data at rest. "
           "Article 9 Multi-factor authentication is required for administrative access. "
           "Article 12 A personal data breach must be reported within 72 hours.")
    reqs = extract_requirements(doc, "UNSEEN-REG")
    assert len(reqs) == 3
    for r in reqs:
        s.ingest(r)
    enc = next(r for r in reqs if "encryption" in r.concepts)
    maps = eng.map_control(enc, "GDPR")
    assert any(m.target == "GDPR:Art.32" for m in maps)
    breach = next(r for r in reqs if "breach_notification" in r.concepts)
    cmaps = eng.map_control(breach, "PDPL")
    assert any(m.target == "PDPL:Art.7" for m in cmaps)


def test_trace_is_auditable():
    s = _store()
    eng = MappingEngine(s)
    tr = eng.trace("GDPR:Art.32", "ISO27001")
    assert tr["requirement"] == "GDPR:Art.32"
    assert tr["maps_to"] and "fully_covered" in tr
