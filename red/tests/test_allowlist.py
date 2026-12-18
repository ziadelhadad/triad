import pytest

from red.app.triad_red.allowlist import Allowlist, TargetNotAllowed

AL = Allowlist.from_env("juice-shop,nilecart-shop,127.0.0.1,localhost,10.50.0.0/16")


@pytest.mark.parametrize("url", [
    "http://juice-shop:3000/rest",
    "http://127.0.0.1:8000/",
    "http://localhost/api",
    "http://10.50.20.20/login",
])
def test_allowed(url):
    AL.check(url)  # no raise
    assert AL.allows(url)


@pytest.mark.parametrize("url", [
    "http://evil.example.com/",
    "http://169.254.169.254/latest/meta-data/",  # cloud metadata, classic SSRF pivot
    "http://8.8.8.8/",
    "https://university.edu/",
    "http://10.60.0.1/",  # just outside the lab subnet
])
def test_blocked(url):
    assert not AL.allows(url)
    with pytest.raises(TargetNotAllowed):
        AL.check(url)


def test_no_host_rejected():
    with pytest.raises(TargetNotAllowed):
        AL.check("not-a-url")
