"""Shared execution budgets, canonical requests and final-suite selection."""
from __future__ import annotations

import hashlib
import json
import ast
import re
from datetime import datetime, timezone
from pathlib import Path
import platform
import sys
import time

from ..backends import ramulator2_capability
from ..contracts import PlatformTrace, Precondition
from ..ir import WorkloadIR
from ..points import PointRegistry, evaluate_points, integrity_report, timing_report
from .execution import NativeSession
from .semantics import IllegalCondition, ObservableState, Unsupported, check_condition, lower

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "experiments"


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()




def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2) + "\n")
    tmp.replace(path)






def canonical_block(block):
    ignored = {"gap"} if any(r.dependencies for r in block.requests) else {"label", "gap"}
    return {"requests": [{**{k: v for k, v in r.as_dict().items() if k not in ignored},
                           "gap": (block.timing.tail_gap if i == len(block.requests) - 1 and block.timing.tail_gap
                                   else block.timing.inter_request_gap if r.gap is None else r.gap)}
                          for i, r in enumerate(block.requests)],
            "precondition": block.precondition.as_dict(), "postcondition": dict(block.postcondition),
            "required_capabilities": sorted(block.required_capabilities),
            "address_relation": block.address_relation.as_dict(),
            **({"maintenance_actions": [{**a, "after_request": next(i for i,r in enumerate(block.requests) if r.label==a["after_request"])}
                 for a in block.metadata["maintenance_actions"]]} if block.metadata.get("maintenance_actions") else {}),
            **({"reset_after_requests":block.metadata["reset_after_requests"]}
               if "reset_after_requests" in block.metadata else {})}


class BudgetExceeded(ValueError):
    pass


class BudgetSession(NativeSession):
    """Enforce runtime limits for every block, including generated bridge and suffix."""

    def __init__(self, config, *, max_requests, max_workload_cycles):
        super().__init__(config)
        self.max_requests = max_requests
        self.max_workload_cycles = max_workload_cycles
        self.observing = False

    def tick(self):
        if not self.observing and self.cycle >= self.max_workload_cycles < self.config["max_cycles"]:
            raise BudgetExceeded("observed total workload cycle budget")
        super().tick()

    def stream(self, workload, **kwargs):
        count = sum(len(b.requests) for b in workload.blocks)
        if len(self.requests) + count > self.max_requests:
            raise BudgetExceeded("observed total request budget (context/bridge/suffix)")
        return super().stream(workload, **kwargs)

    def finish(self):
        self.observing = True
        return super().finish()


def static_check(blocks, suffix, mode, initial_wait, bridge, budget, capability, max_requests, horizon):
    """Validate this candidate's declarations before consulting any execution cache."""
    if mode not in {"blocks", "stream"} or type(initial_wait) is not int or initial_wait < 0:
        raise ValueError("invalid execution mode or initial wait")
    if bridge not in {None, False, True} or bridge and (suffix is None or budget is None):
        raise ValueError("bridge requires a suffix and explicit budget")
    all_blocks = (*blocks, *((suffix,) if suffix is not None else ()))
    if not all_blocks:
        raise ValueError("empty candidate")
    lower(WorkloadIR("static-check", all_blocks), capability)
    for block in all_blocks:
        for condition in (block.precondition, Precondition(fields=block.postcondition)):
            # Known deadlines may not yet be observed. Validate their vocabulary here,
            # but defer deadline/state satisfaction to the real execution boundary.
            windows = condition.fields.get("timing_ready", [])
            for key in windows:
                if not isinstance(key, str) or not re.fullmatch(r"b(?:[0-9]|1[0-5]):(?:act|read|write|pre)", key):
                    raise Unsupported(f"timing window:{key}")
            checked = check_condition(ObservableState(banks={b: {"row": None, "serviced": False} for b in range(16)},
                                      timing_timers={key: 0 for key in windows}), condition, capability)
            if checked["status"] == "unsupported":
                raise Unsupported("; ".join(checked["reasons"]))
    if mode == "stream" and any(b.precondition.requires or b.precondition.fields or b.postcondition for b in blocks):
        raise Unsupported("stream mode cannot bypass block-boundary conditions")
    total = sum(len(b.requests) for b in all_blocks)
    request_limit = min(max_requests, budget.max_total_requests) if budget is not None else max_requests
    cycle_limit = min(horizon, budget.max_total_cycles) if budget is not None else horizon
    if total > request_limit:
        raise BudgetExceeded("total request budget includes suffix")
    if suffix is not None and budget is not None and (sum(len(b.requests) for b in blocks) > budget.max_context_requests
                               or initial_wait > budget.max_context_cycles):
        raise BudgetExceeded("context request/cycle budget")
    minimum = initial_wait + sum(1 + r["gap"] for b in all_blocks for r in canonical_block(b)["requests"])
    if minimum > cycle_limit:
        raise BudgetExceeded("minimum request/wait cycles exceed workload budget")
    return request_limit, cycle_limit


def select_suite(records, public_ids, maximum=8):
    """Fixed greedy public marginal-union/cycle selector with digest tie breaks."""
    allowed = set(public_ids)
    candidates = {}
    for record in records:
        if record["status"] != "accepted":
            continue
        ids = {h["point_id"] for h in record["point_hits"] if h["hit"]}
        if {h["point_id"] for h in record["point_hits"]} - allowed:
            raise ValueError("selector received nonpublic point results")
        if record["charged_cycles"] <= 0:
            raise ValueError("selector requires standalone replay cost, not zero cached cost")
        candidates[record["candidate_digest"]] = (record, ids)
    selected, covered = [], set()
    while candidates and len(selected) < maximum:
        key = min(candidates, key=lambda k: (-len(candidates[k][1] - covered) / candidates[k][0]["charged_cycles"], k))
        record, points = candidates.pop(key)
        if not points - covered:
            break
        selected.append(record["candidate_digest"])
        covered.update(points)
    return {"candidate_digests": selected, "public_union": sorted(covered)}




def select_search_suite(records, public_ids, maximum=None, replacements=()):
    """Greedy coverage/cost selection; by default retain the discovered union."""
    allowed = set(public_ids)
    candidates = {}
    for r in records:
        if r["status"] != "accepted":
            continue
        if {h["point_id"] for h in r["point_hits"]} - allowed:
            raise ValueError("hidden/nonpublic result supplied to search selector")
        if r["standalone_replay_cycles"] <= 0 or r["completion_cycles"] is None:
            raise ValueError("suite selector requires measured workload and standalone replay costs")
        candidates[r["candidate_digest"]] = (r, {h["point_id"] for h in r["point_hits"] if h["hit"]})
    available=dict(candidates)
    selected, covered = [], set()
    while candidates and (maximum is None or len(selected) < maximum):
        key = min(candidates, key=lambda k: (-len(candidates[k][1] - covered) / candidates[k][0]["standalone_replay_cycles"],
                  candidates[k][0]["completion_cycles"], candidates[k][0]["request_count"], k))
        r, hits = candidates.pop(key)
        if not hits - covered:
            break
        selected.append(r)
        covered.update(hits)
    changed=True
    while changed:
        changed=False
        for replacement in replacements:
            if not replacement["accepted"] or replacement["child"] not in available:continue
            child,hits=available[replacement["child"]]
            parents=[r for r in selected if r["candidate_digest"] in replacement["parents"]
                     and r["candidate_digest"]!=replacement["child"]]
            if not parents:continue
            remaining=[r for r in selected if r not in parents]
            child_selected=any(r["candidate_digest"]==replacement["child"] for r in remaining)
            cost=sum(r["standalone_replay_cycles"] for r in parents)
            union=hits | set().union(*(available[r["candidate_digest"]][1] for r in remaining))
            added_cost=0 if child_selected else child["standalone_replay_cycles"]
            if added_cost<cost and covered<=union:
                selected=remaining if child_selected else remaining+[child]
                covered=union;changed=True
    return {"candidate_digests": [r["candidate_digest"] for r in selected], "public_union": sorted(covered),
            "estimated_standalone_replay_cycles": sum(r["standalone_replay_cycles"] for r in selected),
            "workload_completion_cycle_sum": sum(r["completion_cycles"] for r in selected),
            "request_count": sum(r["request_count"] for r in selected)}


