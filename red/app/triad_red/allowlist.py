"""Hard-coded target allowlist (requirement R-SAFE-02).

Every outbound request from the agent goes through this check. Attacking anything
outside localhost / the lab subnet / named lab hosts is refused *before* the request
is built, and refusal is a hard error, never a silent skip.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse


# Fixed set of synthetic targets the agent is permitted to attack. This is the
# containment boundary (R-SAFE-02): it is NOT derived from any URL passed on the
# command line, so a mistyped or hostile --base cannot widen it.
DEFAULT_TARGETS = ["nilecart", "nilecart-mobile", "127.0.0.1", "localhost"]


class TargetNotAllowed(Exception):
    """Raised when a target is outside the allowlist. Must never be swallowed."""


class Allowlist:
    def __init__(self, entries: list[str]):
        self.hostnames: set[str] = set()
        self.networks: list[ipaddress._BaseNetwork] = []
        for raw in entries:
            entry = raw.strip().lower()
            if not entry:
                continue
            try:
                # Accept bare IPs and CIDR subnets.
                self.networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                self.hostnames.add(entry)

    @classmethod
    def from_env(cls, value: str) -> "Allowlist":
        return cls(value.split(","))

    @classmethod
    def default(cls) -> "Allowlist":
        """The fixed synthetic-target allowlist. Not influenced by any input URL."""
        return cls(list(DEFAULT_TARGETS))

    def check(self, url: str) -> None:
        host = (urlparse(url).hostname or "").lower()
        if not host:
            raise TargetNotAllowed(f"no host in URL: {url!r}")
        if host in self.hostnames:
            return
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            raise TargetNotAllowed(
                f"host {host!r} is not in the allowlist {sorted(self.hostnames)}"
            )
        if any(ip in net for net in self.networks):
            return
        raise TargetNotAllowed(f"IP {host} is not in any allowed network")

    def allows(self, url: str) -> bool:
        try:
            self.check(url)
            return True
        except TargetNotAllowed:
            return False
