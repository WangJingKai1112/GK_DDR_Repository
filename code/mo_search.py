"""Candidate structure and multiobjective helpers used by shared search."""
from __future__ import annotations

from dataclasses import dataclass
import math

from ..ir import SemanticBlock, WorkloadIR
from .bridge import ExecutionBudget

EPSILON = (0.01, 0.01, 0.01)


@dataclass(frozen=True)
class Individual:
    blocks: tuple[SemanticBlock, ...]
    mode: str = "stream"
    initial_wait: int = 0
    suffix: SemanticBlock | WorkloadIR | None = None
    bridge: bool = False
    budget: ExecutionBudget | None = None
    parent_ids: tuple[str, ...] = ()
    operator: str = "common_initial"
    purpose: str = "candidate"
    boundary_waits: tuple[int, ...] = ()
    reference_entry_policy: str = "drained"

    def __post_init__(self):
        object.__setattr__(self, "blocks", tuple(self.blocks))
        object.__setattr__(self, "parent_ids", tuple(self.parent_ids))
        object.__setattr__(self, "boundary_waits", tuple(self.boundary_waits))
        if not self.blocks:
            raise ValueError("an MO individual needs at least one context/workload block")
        if self.bridge != (self.suffix is not None):
            raise ValueError("bridge candidates must carry an explicit suffix")
        if self.reference_entry_policy not in {"drained", "post_refresh"}:
            raise ValueError("unknown reference entry policy")
        if self.reference_entry_policy != "drained" and not self.bridge:
            raise ValueError("reference entry policy requires an explicit suffix")


def epsilon_dominates(left, right, epsilon=EPSILON):
    """Maximizing epsilon dominance for normalized (gain, -cost, novelty)."""
    return (all(a >= b - e for a, b, e in zip(left, right, epsilon))
            and any(a > b + e for a, b, e in zip(left, right, epsilon)))


def crowding_distances(entries):
    if len(entries) <= 2:
        return {entry.record["candidate_digest"]: math.inf for entry in entries}
    result = {entry.record["candidate_digest"]: 0.0 for entry in entries}
    for dimension in range(3):
        ordered = sorted(entries, key=lambda x: (x.objectives[dimension], x.record["candidate_digest"]))
        lo, hi = ordered[0].objectives[dimension], ordered[-1].objectives[dimension]
        result[ordered[0].record["candidate_digest"]] = math.inf
        result[ordered[-1].record["candidate_digest"]] = math.inf
        if hi == lo:
            continue
        for i in range(1, len(ordered) - 1):
            key = ordered[i].record["candidate_digest"]
            if not math.isinf(result[key]):
                result[key] += (ordered[i + 1].objectives[dimension] - ordered[i - 1].objectives[dimension]) / (hi - lo)
    return result

