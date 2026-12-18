"""AI-assisted threat modelling helper (G-RSK-02): STRIDE per asset and Single-Point-of-Failure
detection from the asset dependency graph in the asset profiles."""
from __future__ import annotations

STRIDE = ["Spoofing", "Tampering", "Repudiation", "InformationDisclosure", "DenialOfService", "ElevationOfPrivilege"]


def find_spofs(assets: list[dict]) -> list[dict]:
    """A SPOF is an asset many others depend on, directly or transitively, with no listed alternative.
    Returns assets ranked by how many others would fail if it went down."""
    by_id = {a["asset_id"]: a for a in assets}
    # Count transitive dependents.
    def dependents(target: str) -> set[str]:
        out, stack = set(), [a["asset_id"] for a in assets]
        changed = True
        deps = {a["asset_id"]: set(a.get("depends_on", [])) for a in assets}
        # transitive closure
        closure = {k: set(v) for k, v in deps.items()}
        for _ in range(len(assets)):
            for k in closure:
                for d in list(closure[k]):
                    closure[k] |= deps.get(d, set())
        return {k for k, v in closure.items() if target in v}
    results = []
    for a in assets:
        deps = dependents(a["asset_id"])
        if deps:
            results.append({"asset_id": a["asset_id"], "name": a.get("name"),
                            "dependent_count": len(deps), "dependents": sorted(deps),
                            "criticality_tier": a["criticality_tier"],
                            "is_spof": len(deps) >= 2 and a["criticality_tier"] <= 2})
    return sorted(results, key=lambda r: (-r["dependent_count"], r["criticality_tier"]))
