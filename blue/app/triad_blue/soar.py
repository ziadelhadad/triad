"""Vendor-neutral SOAR (B-SOAR-01, B-ARC-07/08). One containment decision ("block this IP",
"isolate this host", "disable this account") dispatches to the right adapter without the
detection logic knowing the vendor. High-impact actions on protected/high-criticality assets
require human approval, and the detection's explanation is surfaced at the approval moment
(B-ARC-08). Every action is appended to an audit log (B-XAI-03)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol


class Adapter(Protocol):
    vendor: str
    def block_ip(self, ip: str) -> str: ...
    def isolate_host(self, host: str) -> str: ...
    def disable_account(self, user: str) -> str: ...


class FortiGateAdapter:
    """Targets the FortiOS REST API shape (address object + policy). Emulated in the lab."""
    vendor = "fortigate"
    def block_ip(self, ip: str) -> str: return f"POST /api/v2/cmdb/firewall/address {{name:block_{ip}}}; policy deny"
    def isolate_host(self, host: str) -> str: return f"quarantine host {host} via FortiSwitch"
    def disable_account(self, user: str) -> str: raise NotImplementedError("firewall cannot disable AD account")


class CiscoASAAdapter:
    vendor = "cisco_asa"
    def block_ip(self, ip: str) -> str: return f"configure terminal; access-list OUT deny ip host {ip} any"
    def isolate_host(self, host: str) -> str: return f"shutdown switchport for {host}"
    def disable_account(self, user: str) -> str: raise NotImplementedError


class NftablesAdapter:
    vendor = "nftables"
    def block_ip(self, ip: str) -> str: return f"nft add rule inet filter input ip saddr {ip} drop"
    def isolate_host(self, host: str) -> str: return f"nft add rule inet filter forward iifname {host} drop"
    def disable_account(self, user: str) -> str: raise NotImplementedError


class SambaADAdapter:
    vendor = "samba_ad"
    def block_ip(self, ip: str) -> str: raise NotImplementedError
    def isolate_host(self, host: str) -> str: raise NotImplementedError
    def disable_account(self, user: str) -> str: return f"samba-tool user disable {user}"


class LinuxHostAdapter:
    vendor = "linux_host"
    def block_ip(self, ip: str) -> str: return f"iptables -A INPUT -s {ip} -j DROP"
    def isolate_host(self, host: str) -> str: return f"nmcli networking off on {host}"
    def disable_account(self, user: str) -> str: return f"usermod -L {user}"


ACTION_HANDLERS = {
    "block_ip": lambda a, t: a.block_ip(t),
    "isolate_host": lambda a, t: a.isolate_host(t),
    "disable_account": lambda a, t: a.disable_account(t),
}

# Which actions are high-impact and need approval on protected/high-criticality assets.
HIGH_IMPACT = {"isolate_host", "disable_account"}


@dataclass
class SOARResult:
    action: str
    vendor: str
    target: str
    # executed = the policy gate passed and the vendor command was produced. The adapters never send
    # it to a device, so `simulated` stays True; there is no "verified on the device" state yet.
    status: str               # executed | pending_approval | skipped | error
    command: str | None = None
    approved_by: str | None = None
    reason: str | None = None
    simulated: bool = True


@dataclass
class SOAR:
    adapters: dict[str, Adapter]
    audit: list[dict] = field(default_factory=list)

    def act(self, *, action: str, target: str, vendor: str, asset_tier: int | None,
            protected: bool, explanation: dict, approver: str | None = None) -> SOARResult:
        # An unknown tier counts as critical: missing GRC data must never skip the approval gate.
        critical = asset_tier is None or asset_tier <= 2
        needs_approval = protected or (action in HIGH_IMPACT and critical)
        if needs_approval and not approver:
            res = SOARResult(action, vendor, target, "pending_approval",
                             reason="high-impact action on protected/critical asset awaits human sign-off")
            self._log(res, explanation)
            return res
        adapter = self.adapters.get(vendor)
        if not adapter:
            res = SOARResult(action, vendor, target, "error", reason=f"no adapter for {vendor}")
            self._log(res, explanation)
            return res
        try:
            cmd = ACTION_HANDLERS[action](adapter, target)
            res = SOARResult(action, vendor, target, "executed", command=cmd, approved_by=approver)
        except NotImplementedError as e:
            res = SOARResult(action, vendor, target, "skipped", reason=str(e) or "unsupported on vendor")
        self._log(res, explanation)
        return res

    def _log(self, res: SOARResult, explanation: dict) -> None:
        self.audit.append({
            "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "action": res.action, "vendor": res.vendor, "target": res.target,
            "status": res.status, "approved_by": res.approved_by, "reason": res.reason,
            "command": res.command, "simulated": res.simulated, "explanation": explanation,
        })


def default_soar() -> SOAR:
    return SOAR(adapters={a.vendor: a for a in
                          (FortiGateAdapter(), CiscoASAAdapter(), NftablesAdapter(),
                           SambaADAdapter(), LinuxHostAdapter())})
