"""Lab telemetry generator -> parsers -> detector: the three required multi-stage attack scenarios
(S1 network, S2 Windows/AD, S3 Linux) must each raise the right alert. Evidence for B-SIM-01."""
import importlib.util
import pathlib

from blue.app.triad_blue.detect import Detector
from blue.app.triad_blue.parsers import (parse_auditd, parse_cisco_asa, parse_fortigate,
                                         parse_linux_auth, parse_suricata, parse_windows)

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _gen():
    spec = importlib.util.spec_from_file_location(
        "lab_gen", ROOT / "targets/lab/telemetry/generate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_PARSERS = {"suricata": parse_suricata, "fortigate": parse_fortigate, "cisco_asa": parse_cisco_asa,
            "windows": parse_windows, "linux_auth": parse_linux_auth, "auditd": parse_auditd}


def _events(recs):
    return [_PARSERS[r["source"]](r["data"]) for r in recs]


def test_three_scenarios_detected():
    gen = _gen()
    data = gen.generate_all("EXR-20261224-LAB")
    det = Detector()

    s1 = {a.technique_id for a in det.detect(_events(data["S1_network"]))}
    assert "T1557.002" in s1          # ARP poisoning
    assert "T1071.004" in s1          # DNS tunnelling

    s2 = {a.technique_id for a in det.detect(_events(data["S2_windows_ad"]))}
    assert "T1110.003" in s2          # password spraying
    assert "T1558.003" in s2          # kerberoasting

    s3 = {a.technique_id for a in det.detect(_events(data["S3_linux"]))}
    assert "T1110" in s3 or "T1110.001" in s3   # SSH brute force
    assert "T1548.003" in s3 or "T1053.003" in s3   # sudo abuse / cron persistence


def test_generator_labels_run_id():
    gen = _gen()
    data = gen.generate_all("EXR-20261224-LAB")
    assert data["exercise_run_id"] == "EXR-20261224-LAB"
    assert len(data["S1_network"]) and len(data["S2_windows_ad"]) and len(data["S3_linux"])
