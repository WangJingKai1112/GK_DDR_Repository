"""Observable state, checked conditions and request-only lowering.

Snapshots are reconstructed from a complete public bus trace; no DUT state is
assigned. Timing deadlines are planning constraints, not a replacement for the
independent command timing oracle.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import re
from typing import Mapping

from ..addressing import decode, physical_column
from ..contracts import BackendCapability, PlatformTrace, Precondition, StateSnapshot
from ..ir import AddressRelation, WorkloadIR
from ..points import CAS_COMMANDS, _command_events


class Unsupported(ValueError):
    pass


class ObservationIncomplete(Unsupported):
    """A launched workload lacks observations required for evaluation."""


class IllegalCondition(ValueError):
    pass


@dataclass(frozen=True)
class ObservableState(StateSnapshot):
    cycle: int = 0
    last_command_cycle: int | None = None
    last_refresh_cycle: int | None = None
    pending_requests: int = 0
    observed: bool = True
    issues: tuple[str, ...] = ()
    timings: Mapping[str, int] = field(default_factory=dict)

    def as_dict(self):
        return {**super().as_dict(), "cycle": self.cycle,
                "last_command_cycle": self.last_command_cycle,
                "last_refresh_cycle": self.last_refresh_cycle,
                "pending_requests": self.pending_requests, "observed": self.observed,
                "issues": list(self.issues), "timings": dict(self.timings)}

    def remaining(self, key: str) -> int:
        return max(0, self.timing_timers.get(key, 0) - self.cycle)

    def signature(self):
        return {"banks": {str(b): v.get("row") for b, v in self.banks.items()},
                "direction": self.last_direction, "refresh_age": self.refresh_age,
                "pending": self.pending_requests,
                "remaining": {k: self.remaining(k) for k in sorted(self.timing_timers)
                              if self.remaining(k)}}


class StateTracker:
    """Single-rank DDR4 public command state, sampled at an explicit bus cycle."""

    def __init__(self, trace: PlatformTrace, bank_count: int = 16):
        self.trace = trace
        self.bank_count = bank_count

    def at(self, cycle: int) -> ObservableState:
        if cycle < 0 or cycle > self.trace.payload_cycles:
            raise ValueError("snapshot cycle outside captured interval")
        stream = self.trace.metadata.get("streams", {}).get("command", {})
        if not all(stream.get(k) for k in ("complete", "mapping_verified", "starts_closed")):
            raise Unsupported("state reconstruction requires a complete mapped trace from closed banks")
        timing = self.trace.metadata.get("timing", {})
        ap_timing = self.trace.metadata.get("auto_precharge_timing", timing)
        # Runtime reset invalidates command history as well as data validity.
        # Initialization commands during recalibration are not payload commands.
        resets = [e.cycle for e in self.trace.events if e.cycle <= cycle and
                  e.payload.get("kind") == "reset_recovered"]
        epoch_start = max(resets, default=-1)
        banks = {b: {"row": None, "serviced": False} for b in range(self.bank_count)}
        deadlines: dict[str, int] = {}
        last_direction = None
        last_cmd = last_ref = None
        activations: list[int] = []
        closing: dict[int, int] = {}
        ap_ready: dict[int, int] = {}

        def bound(key, value):
            deadlines[key] = max(deadlines.get(key, 0), int(value))

        def expire(now):
            for bank, due in list(closing.items()):
                if due <= now:
                    banks[bank] = {"row": None, "serviced": False}
                    del closing[bank]

        previous = -1
        for c in _command_events(self.trace):
            t, cmd, b = c["cycle"], c["cmd"], c["bank"]
            if t < previous:
                raise ValueError("nonmonotone command trace")
            previous = t
            if t > cycle:
                break
            if t < epoch_start:
                continue
            expire(t)
            if c["rank"] != 0:
                raise Unsupported("only the frozen single-rank mapper is implemented")
            if cmd == "ZQC":
                # Maintenance is observed but not a request-inducible row change.
                for bank in banks:
                    for op in ("act", "read", "write", "pre"):
                        bound(f"b{bank}:{op}", t + timing.get("nZQCS", 0))
                last_cmd = t
                continue
            if cmd not in CAS_COMMANDS | {"ACT", "PRE", "PREA", "REF"}:
                raise Unsupported(f"unmapped public command {cmd}")
            last_cmd = t
            if cmd in {"REF", "PREA"} or (cmd == "PRE" and c.get("a10") == 1):
                for bank in banks:
                    banks[bank] = {"row": None, "serviced": False}
                    if cmd == "REF":
                        for op in ("act", "read", "write", "pre"):
                            bound(f"b{bank}:{op}", t + timing.get("nRFC", 0))
                    else:
                        bound(f"b{bank}:act", t + timing.get("nRP", 0))
                closing.clear()
                if cmd == "REF":
                    last_ref = t
                continue
            if b not in banks:
                raise ValueError("command bank outside configured geometry")
            if cmd == "ACT":
                if banks[b]["row"] is not None or c["row"] is None:
                    raise ValueError("ACT inconsistent with observed bank state")
                banks[b] = {"row": c["row"], "opened_at": t, "serviced": False}
                ap_ready[b] = t + ap_timing.get("nRAS", 0)
                bound(f"b{b}:read", t + timing.get("nRCD", 0))
                bound(f"b{b}:write", t + timing.get("nRCD", 0))
                bound(f"b{b}:pre", t + timing.get("nRAS", 0))
                bound(f"b{b}:act", t + timing.get("nRC", 0))
                activations.append(t)
                for other in banks:
                    if other != b:
                        bound(f"b{other}:act", t + timing.get("nRRDL" if other // 4 == b // 4 else "nRRDS", 0))
                    if len(activations) >= 4:
                        bound(f"b{other}:act", activations[-4] + timing.get("nFAW", 0))
            elif cmd == "PRE":
                banks[b] = {"row": None, "serviced": False}
                closing.pop(b, None)
                bound(f"b{b}:act", t + timing.get("nRP", 0))
            elif cmd in CAS_COMMANDS:
                if banks[b]["row"] is None or (c["row"] is not None and c["row"] != banks[b]["row"]):
                    raise ValueError("CAS inconsistent with observed open row")
                read = cmd in {"RD", "RDA"}
                last_direction = "READ" if read else "WRITE"
                banks[b]["serviced"] = True
                recovery = timing.get("nRTP", 0) if read else timing.get("nCWL", 0) + timing.get("nBL", 0) + timing.get("nWR", 0)
                bound(f"b{b}:pre", t + recovery)
                ap_recovery = ap_timing.get("nRTP", 0) if read else ap_timing.get("nCWL", 0) + ap_timing.get("nBL", 0) + ap_timing.get("nWR", 0)
                ap_ready[b] = max(ap_ready.get(b, t), t + ap_recovery)
                for other in banks:
                    ccd = timing.get("nCCDL" if other // 4 == b // 4 else "nCCDS", 0)
                    bound(f"b{other}:read", t + (ccd if read else timing.get("nCWL", 0) + timing.get("nBL", 0) + timing.get("nWTRL" if other // 4 == b // 4 else "nWTRS", 0)))
                    bound(f"b{other}:write", t + (max(0, timing.get("nCL", 0) + timing.get("nBL", 0) + 2 - timing.get("nCWL", 0)) if read else ccd))
                if cmd in {"RDA", "WRA"} or c.get("auto_precharge"):
                    closing[b] = ap_ready[b] + ap_timing.get("nRP", 0)
                    bound(f"b{b}:act", closing[b])
        expire(cycle)
        accepted = {e.payload["request_id"] for e in self.trace.events
                    if e.cycle <= cycle and e.kind == "request" and "request_id" in e.payload}
        completed = {e.payload["request_id"] for e in self.trace.events
                     if e.cycle <= cycle and (e.kind == "completed" or e.kind == "rtl_event" and e.payload.get("kind") == "write_interface_completed") and "request_id" in e.payload}
        return ObservableState(banks=banks, timing_timers=deadlines,
                               refresh_age=None if last_ref is None else cycle - last_ref,
                               last_direction=last_direction, cycle=cycle,
                               last_command_cycle=last_cmd, last_refresh_cycle=last_ref,
                               pending_requests=len(accepted - completed), timings=timing)


CONDITION_FIELDS = {"bank_rows", "bank_serviced", "last_direction", "idle", "minimum_idle_cycles",
                    "refresh_after", "refresh_age_max", "timing_ready",
                    "timing_remaining_max", "reset_boundary", "entry_cycle_window"}


def check_condition(state: ObservableState, condition: Precondition, capability: BackendCapability) -> dict:
    missing = sorted(capability.missing(condition.requires))
    unknown = sorted(set(condition.fields) - CONDITION_FIELDS)
    if missing or unknown:
        return {"status": "unsupported", "reasons": [*(f"capability:{k}" for k in missing), *(f"condition:{k}" for k in unknown)]}
    failures = []
    f = condition.fields
    if "entry_cycle_window" in f:
        window=f["entry_cycle_window"]
        if any(type(window.get(k)) is not int or window[k]<0 for k in ("minimum","maximum")) or window["minimum"]>window["maximum"]:
            raise ValueError("invalid entry cycle window")
        if not window["minimum"]<=state.cycle<=window["maximum"]:
            failures.append("entry_cycle_window")
    if "last_direction" in f and f["last_direction"] not in {"READ", "WRITE"}:
        raise ValueError("invalid condition direction")
    for key in ("minimum_idle_cycles", "refresh_after", "refresh_age_max"):
        if key in f and (not isinstance(f[key], int) or f[key] < 0):
            raise ValueError(f"invalid condition cycle: {key}")
    for key, row in f.get("bank_rows", {}).items():
        bank = int(key)
        if row is not None and (not isinstance(row, int) or not 0 <= row < 32768):
            raise ValueError("invalid condition row")
        if bank not in state.banks:
            return {"status": "unsupported", "reasons": [f"bank:{bank}"]}
        if state.banks[bank].get("row") != row:
            failures.append(f"bank_rows:{bank}")
    if "last_direction" in f and state.last_direction != f["last_direction"]:
        failures.append("last_direction")
    for key, expected in f.get("bank_serviced", {}).items():
        bank=int(key)
        if type(expected) is not bool:
            raise ValueError("bank_serviced requires boolean values")
        if bank not in state.banks or "serviced" not in state.banks[bank]:
            return {"status":"unsupported","reasons":[f"unobserved bank service history:{bank}"]}
        if state.banks[bank]["serviced"] != expected:
            failures.append(f"bank_serviced:{bank}")
    if f.get("idle") and state.pending_requests:
        failures.append("idle")
    if "minimum_idle_cycles" in f and state.last_command_cycle is not None and state.cycle - state.last_command_cycle < f["minimum_idle_cycles"]:
        failures.append("minimum_idle_cycles")
    if "refresh_after" in f and (state.last_refresh_cycle is None or state.last_refresh_cycle < f["refresh_after"]):
        failures.append("refresh_after")
    if "refresh_age_max" in f and (state.refresh_age is None or state.refresh_age > f["refresh_age_max"]):
        failures.append("refresh_age_max")
    for key in f.get("timing_ready", []):
        if key not in state.timing_timers:
            return {"status": "unsupported", "reasons": [f"unobserved timing window:{key}"]}
        if state.remaining(key):
            failures.append(f"timing_ready:{key}")
    for key, maximum in f.get("timing_remaining_max", {}).items():
        if (not isinstance(key, str) or not re.fullmatch(r"b(?:[0-9]|1[0-5]):(?:act|read|write|pre)", key)
                or type(maximum) is not int or maximum < 0):
            raise ValueError(f"invalid timing remaining bound: {key}")
        if state.remaining(key) > maximum:
            failures.append(f"timing_remaining_max:{key}:{maximum}")
    if f.get("reset_boundary") and (state.cycle != 0 or state.last_command_cycle is not None or state.pending_requests):
        failures.append("reset_boundary")
    return {"status": "legal" if not failures else "illegal", "reasons": failures}


def lower(workload: WorkloadIR, capability: BackendCapability) -> WorkloadIR:
    """Lower only concrete READ/WRITE streams; conditions stay in the executor."""
    blocks = []
    for block in workload.blocks:
        if capability.missing(block.required_capabilities | frozenset(block.precondition.requires)):
            raise Unsupported(f"missing block capability: {block.block_id}")
        if set(block.precondition.fields) - CONDITION_FIELDS or set(block.postcondition) - CONDITION_FIELDS:
            raise Unsupported(f"unknown block condition: {block.block_id}")
        for r in block.requests:
            if r.address is None:
                raise ValueError("relation must be materialized before request lowering")
            bank, row, column = decode(r.address)
            physical_column(column)
        from .relations import validate_block
        validate_block(block, allow_composite=block.address_relation.relation == "composite")
        blocks.append(replace(block, address_relation=AddressRelation(), precondition=Precondition(), postcondition={}))
    result = replace(workload, blocks=tuple(blocks), metadata={**workload.metadata, "address_mapping": "ddr4-linear-v1"})
    compilation = result.compile(capability)
    if compilation.status != "ok":
        raise Unsupported(compilation.reason)
    return result
