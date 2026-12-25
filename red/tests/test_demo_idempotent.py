"""The live defense runs the demo repeatedly, so every chain must verify on a SECOND run against
the same (stateful) NileCart, not just the first. Regression test for the leftover-state bug where
the attacker session stayed admin and the privilege-escalation step reported 'no escalation'."""
import importlib.util, pathlib
import pytest
from starlette.testclient import TestClient
from triad_red.live_chain import run_live_chain
from triad_red.api_chain import run_api_chain
from triad_red.workflow_chain import run_workflow_chain
from triad_red.llm_chain import run_llm_chain
from triad_red.insecure_output_chain import run_insecure_output_chain
from triad_red.mobile_chain import run_mobile_api_chain

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _app():
    spec = importlib.util.spec_from_file_location("nc_idem", ROOT / "targets/nilecart/app/main.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m.app


@pytest.mark.parametrize("entry", [run_live_chain, run_api_chain, run_workflow_chain, run_llm_chain,
                                   run_insecure_output_chain, run_mobile_api_chain])
def test_chain_verifies_twice_on_same_instance(entry):
    with TestClient(_app(), base_url="http://nilecart") as c:
        first = entry("http://nilecart", "EXR-20261225-R1", client=c)
        second = entry("http://nilecart", "EXR-20261225-R2", client=c)
    assert first.verified, f"{entry.__name__} failed on run 1"
    assert second.verified, f"{entry.__name__} failed on run 2 (leftover state?)"


def test_privesc_step_reverifies_after_prior_admin():
    # Explicitly exercise the fixed path: run the API chain twice; step 2 must be verified both times.
    with TestClient(_app(), base_url="http://nilecart") as c:
        run_api_chain("http://nilecart", "EXR-20261225-R1", client=c)
        again = run_api_chain("http://nilecart", "EXR-20261225-R2", client=c)
    privesc = next(s for s in again.steps if s.action == "privesc_mass_assignment")
    assert privesc.verified, "privilege escalation did not re-verify on the second run"
