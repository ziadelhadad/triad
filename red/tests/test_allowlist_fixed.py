"""The attack allowlist is the containment boundary; a URL passed on the command
line must not be able to widen it (R-SAFE-02)."""
import pytest
from triad_red.allowlist import Allowlist, TargetNotAllowed
from triad_red import live_chain, api_chain, llm_chain


def test_default_allows_only_synthetic_targets():
    al = Allowlist.default()
    assert al.allows("http://nilecart/api/products")
    assert al.allows("http://127.0.0.1:8020/")
    assert not al.allows("http://example.com/")
    assert not al.allows("http://169.254.169.254/latest/meta-data/")


@pytest.mark.parametrize("entry", [live_chain.run_live_chain,
                                   api_chain.run_api_chain,
                                   llm_chain.run_llm_chain])
def test_chains_reject_offlist_base_url(entry):
    # A hostile/mistyped --base must be refused, not silently allowlisted.
    with pytest.raises(TargetNotAllowed):
        entry("http://evil.example.com", "EXR-20261225-0001")
