"""Bounded context selection and executable READ/WRITE/wait/reset plans."""
from __future__ import annotations

from dataclasses import dataclass, replace
import random

from ..addressing import decode, encode
from ..contracts import BackendCapability, BridgeBudget, BridgePlan, Precondition
from ..ir import RequestSpec, SemanticBlock
from .semantics import ObservableState, check_condition


STRATEGIES = ("separate", "direct_concat", "full_concat_bridge", "bounded_context_bridge")


@dataclass(frozen=True)
class ExecutionBudget(BridgeBudget):
    max_context_requests: int = 32
    max_total_cycles: int = 12000

    def __post_init__(self):
        super().__post_init__()
        if self.max_context_requests < 0 or self.max_total_cycles < 0:
            raise ValueError("negative execution budget")

    def as_dict(self):
        return {**super().as_dict(), "max_context_requests": self.max_context_requests,
                "max_total_cycles": self.max_total_cycles}


@dataclass(frozen=True)
class ExecutablePlan(BridgePlan):
    status: str = "planned"
    context_cycles: int = 0
    context_requests: int = 0
    state_after_verified: bool = False
    reason: str | None = None

    def as_dict(self):
        return {**super().as_dict(), "status": self.status, "context_cycles": self.context_cycles,
                "context_requests": self.context_requests, "state_after_verified": self.state_after_verified,
                "reason": self.reason}


def plan(state: ObservableState, pre: Precondition, capability: BackendCapability,
         budget: ExecutionBudget, *, context_requests=0, suffix_requests=1, allow_reset=False,
         protected_addresses=()) -> ExecutablePlan:
    base = dict(backend_id=capability.backend_id, state_before=state, state_after=state,
                context_cycles=state.cycle, context_requests=context_requests)

    def reject(status, reason):
        return ExecutablePlan(**base, status=status, legal=False, reason=reason,
                              unsupported_reason=reason if status == "unsupported" else None)

    if not capability.supports({"request_stream"}):
        return reject("unsupported", "request-only planner requires request_stream capability")
    if state.cycle > budget.max_context_cycles or context_requests > budget.max_context_requests:
        return reject("budget_exceeded", "context budget")
    checked = check_condition(state, pre, capability)
    if checked["status"] == "unsupported":
        return reject("unsupported", "; ".join(checked["reasons"]))
    ops = []
    fields = pre.fields
    if fields.get("reset_boundary") and checked["status"] != "legal":
        if not allow_reset:
            return reject("unsupported", "reset requires an explicit new-evaluation boundary")
        ops.append({"op": "RESET_EVALUATION", "semantics": "new controller instance; not injected state"})
    else:
        wait = max([0, *(state.remaining(key) for key in fields.get("timing_ready", []))])
        for key, maximum in fields.get("timing_remaining_max", {}).items():
            wait = max(wait, state.remaining(key) - maximum)
        # A different open row can only be reached after its observed PRE
        # recovery deadline. The following request induces the transition;
        # the state condition is checked again after real service.
        for bank_, desired_row in fields.get("bank_rows", {}).items():
            bank = int(bank_)
            current_row = state.banks[bank]["row"]
            if current_row is not None and desired_row is not None and current_row != desired_row:
                wait = max(wait, state.remaining(f"b{bank}:pre"))
        if "minimum_idle_cycles" in fields and state.last_command_cycle is not None:
            wait = max(wait, fields["minimum_idle_cycles"] - (state.cycle - state.last_command_cycle))
        refresh_needed = ("refresh_after" in fields and "refresh_after" in checked["reasons"]
                          or "refresh_age_max" in checked["reasons"])
        close_needed = any(row is None and state.banks[int(bank)]["row"] is not None
                           for bank,row in fields.get("bank_rows",{}).items())
        if close_needed:
            if not state.timings.get("nREFI"):
                return reject("unsupported", "closed-row restoration requires observed autonomous refresh timing")
            # A drained request interface cannot issue PRE directly. Wait through
            # one refresh interval, then rebuild the required open rows with requests.
            next_refresh=(state.last_refresh_cycle+state.timings["nREFI"] if state.last_refresh_cycle is not None
                          else state.cycle+state.timings["nREFI"])
            wait = max(wait, max(0,next_refresh-state.cycle) + state.timings.get("nRFC",0) + 32)
            refresh_needed = True
        if refresh_needed:
            if not state.timings.get("nREFI"):
                return reject("unsupported", "no observed refresh timing")
            period = state.timings["nREFI"]
            next_due = ((state.last_refresh_cycle + period) if state.last_refresh_cycle is not None
                        else state.cycle + period)
            wait = max(wait, next_due + state.timings.get("nRFC", 0) + 32 - state.cycle)
        if fields.get("idle") and state.pending_requests:
            ops.append({"op": "DRAIN"})
        if wait:
            ops.append({"op": "WAIT", "cycles": wait})
        for bank_, row in fields.get("bank_rows", {}).items():
            bank = int(bank_)
            current_row = state.banks[bank]["row"]
            serviced=fields.get("bank_serviced",{}).get(str(bank))
            if row is not None and serviced is False and (refresh_needed or current_row!=row or
                    state.banks[bank].get("serviced") is not False):
                return reject("unsupported","request service cannot establish an unserviced open row; retain its causal context")
            if current_row == row and not refresh_needed and not (serviced is True and
                    state.banks[bank].get("serviced") is not True):
                continue
            if row is None:
                if current_row is not None and not refresh_needed:
                    return reject("unsupported", "request-only backend cannot guarantee a closed-row target; PRE/PREA is unavailable")
                continue
            ops.append({"op": fields.get("last_direction", "READ"), "address": encode(bank, row, 0),
                        "purpose": "request-induced row transition",
                        "requires_observed": [f"b{bank}:pre"] if current_row is not None else []})
        if "last_direction" in checked["reasons"] and not any(o["op"] in {"READ", "WRITE"} for o in ops):
            # A request after the refresh wait must not reopen a bank that the
            # target explicitly requires closed. Use an unconstrained bank (or
            # a required open row), even if all currently open rows are targets.
            allowed = [(b, fields.get("bank_rows", {}).get(str(b), v["row"]))
                       for b, v in state.banks.items()
                       if fields.get("bank_rows", {}).get(str(b), "unconstrained") is not None]
            if not allowed:
                return reject("unsupported", "direction request would reopen a required closed bank")
            row = next(((b, r) for b, r in allowed if r is not None), (allowed[0][0], 0))
            ops.append({"op": fields["last_direction"], "address": encode(*row, 0), "purpose": "request-induced direction"})
    protected=set(protected_addresses)
    for operation in ops:
        if operation["op"]=="WRITE":
            bank,row,_=decode(operation["address"])
            address=next((encode(bank,row,c) for c in range(128) if encode(bank,row,c) not in protected),None)
            if address is None:
                return reject("unsupported","no scratch address outside target data")
            operation["address"]=address
    if "entry_cycle_window" in fields:
        window=fields["entry_cycle_window"]
        if state.cycle>window["maximum"]:
            return reject("unsupported","observed refresh entry window has passed")
        quantum=window.get("quantum",1)
        minimum=max(window["minimum"],state.cycle)
        maximum=min(window["maximum"],state.cycle+budget.max_bridge_cycles,budget.max_total_cycles)
        minimum=((minimum+quantum-1)//quantum)*quantum
        maximum=(maximum//quantum)*quantum
        if minimum>maximum:
            return reject("budget_exceeded","refresh entry window outside bridge budget")
        target=((minimum+maximum)//(2*quantum))*quantum
        ops.append({"op":"WAIT_UNTIL","cycle":target,"request_cycles":window.get("request_cycles",0)})
    requests = sum(op["op"] in {"READ", "WRITE"} for op in ops)
    waiting = sum(op.get("cycles", 0) for op in ops)
    if "entry_cycle_window" in fields:
        waiting=max(waiting,ops[-1]["cycle"]-state.cycle)
    if requests > budget.max_bridge_requests or waiting > budget.max_bridge_cycles:
        return reject("budget_exceeded", "planned bridge budget")
    if state.cycle + waiting > budget.max_total_cycles:
        return reject("budget_exceeded", "planned total cycle budget")
    if context_requests + requests + suffix_requests > budget.max_total_requests:
        return reject("budget_exceeded", "total request budget")
    return ExecutablePlan(**base, operations=tuple(ops), bridge_request_count=requests,
                          bridge_cycles=waiting, fallback_used=any(o["op"] == "RESET_EVALUATION" for o in ops))


def protected_request_addresses(block, platform, *, beat_bytes=None):
    if platform == "litedram":
        from ..litedram_backend import physical_address
        result=set()
        for r in block.requests:
            start=physical_address(r.address)+r.byte_offset
            for beat in range(r.burst_length):
                word=(start+(beat_bytes or 16)*beat)//16
                result.add(encode((word>>4)&7,word>>7,word&15))
        return result
    if platform=="opendram":
        from ..opendram_backend import _axi_address, _logical_address
        return { _logical_address(_axi_address(r.address)+64*i)
                 for r in block.requests for i in range(r.burst_length)}
    if platform == "vivado_xsim_mig":
        from ..mig_backend import mig_address
        result = set()
        for request in block.requests:
            base = mig_address(*decode(request.address))
            for beat in range(request.burst_length):
                address = base + 8*beat
                result.add(encode(((address>>5)&3)|(((address>>3)&3)<<2), address>>14, (address>>7)&127))
        return result
    return {r.address for r in block.requests}


def execute_plan(session, p: ExecutablePlan, pre: Precondition, budget: ExecutionBudget, new_session):
    if not p.legal:
        return session, p
    start = session.cycle
    elapsed = 0
    for i, operation in enumerate(p.operations):
        op = operation["op"]
        if op == "WAIT":
            session.wait(operation["cycles"])
        elif op == "WAIT_UNTIL":
            session.wait(max(0,operation["cycle"]-session.cycle))
        elif op == "DRAIN":
            session.drain()
        elif op in {"READ", "WRITE"}:
            for key in operation.get("requires_observed", []):
                remaining = session.snapshot().remaining(key)
                if remaining:
                    session.wait(remaining)
            session.block(SemanticBlock(f"bridge-{i}", "bridge_request", (RequestSpec(op, operation["address"],label=f"bridge-{len(session.requests)}"),)))
            bank, row, _ = decode(operation["address"])
            checked_request = check_condition(
                session.snapshot(), Precondition(fields={"bank_rows": {str(bank): row}}),
                session.backend.capability)
            if checked_request["status"] != "legal":
                return session, replace(p, legal=False, status=checked_request["status"],
                                        reason="bridge request did not establish requested bank row: " + "; ".join(checked_request["reasons"]))
        elif op == "RESET_EVALUATION":
            elapsed += session.cycle - start
            session = new_session()
            start = 0
        else:
            return session, replace(p, legal=False, status="unsupported", unsupported_reason=f"command {op} cannot be lowered")
        elapsed_now = elapsed + session.cycle - start
        if elapsed_now > budget.max_bridge_cycles or session.cycle > budget.max_total_cycles:
            return session, replace(p, legal=False, status="budget_exceeded", bridge_cycles=elapsed_now, reason="observed bridge budget")
    after = session.snapshot()
    checked = check_condition(after, pre, session.backend.capability)
    if checked["status"] == "illegal" and any(
            reason.startswith("timing_remaining_max:") for reason in checked["reasons"]):
        temporal_wait = max((after.remaining(key) - maximum
                             for key, maximum in pre.fields.get("timing_remaining_max", {}).items()),
                            default=0)
        if temporal_wait > 0:
            session.wait(temporal_wait)
            elapsed_now = elapsed + session.cycle - start
            if elapsed_now > budget.max_bridge_cycles or session.cycle > budget.max_total_cycles:
                return session, replace(p, legal=False, status="budget_exceeded",
                                        bridge_cycles=elapsed_now, reason="observed bridge budget")
            after = session.snapshot()
            checked = check_condition(after, pre, session.backend.capability)
    return session, replace(p, state_after=after, state_after_verified=checked["status"] == "legal",
                            bridge_cycles=elapsed + session.cycle - start,
                            legal=checked["status"] == "legal", status=checked["status"],
                            reason="; ".join(checked["reasons"]) or None,
                            unsupported_reason="; ".join(checked["reasons"]) if checked["status"] == "unsupported" else None)


def context_candidates(prefix: tuple[SemanticBlock, ...], budget: ExecutionBudget):
    """Shortest whole-block suffix first; actual replay must confirm equivalence."""
    for count in range(1, len(prefix) + 1):
        candidate = prefix[-count:]
        if sum(len(b.requests) for b in candidate) <= budget.max_context_requests:
            yield candidate


def trace_context_candidates(prefix: tuple[SemanticBlock, ...], state, budget: ExecutionBudget,
                             *, seed: int = 0, strategy: str = "bounded_context_bridge"):
    """Select replayable request contexts using a trace-derived suffix state.

    This never injects state: candidates are only request prefixes that a
    backend can execute. The state signature ranks probes, and every retained
    candidate still requires real replay before it can be admitted.
    """
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown bridge strategy: {strategy}")
    blocks = tuple(prefix)
    if strategy in {"separate", "direct_concat"}:
        yield ()
        return
    if strategy == "full_concat_bridge":
        if sum(len(b.requests) for b in blocks) <= budget.max_context_requests:
            yield blocks
        return
    candidates = list(context_candidates(blocks, budget))
    if not candidates:
        return
    desired_rows = {int(bank): row.get("row") for bank, row in state.banks.items()}
    desired_direction = state.last_direction
    desired_remaining = {key: state.remaining(key) for key in state.timing_timers
                         if state.remaining(key) > 0}
    desired_refresh_age = state.refresh_age
    def rank(candidate):
        score = 0
        for request in (r for b in candidate for r in b.requests):
            bank, row, _ = decode(request.address)
            if desired_rows.get(bank) == row:
                score += 2
            if desired_direction and request.op == desired_direction:
                score += 1
        gaps = [r.gap or 0 for b in candidate for r in b.requests]
        elapsed = sum(1 + gap for gap in gaps)
        if desired_refresh_age is not None and state.timings.get("nREFI"):
            phase = (desired_refresh_age + elapsed) % state.timings["nREFI"]
            score += max(0, 4 - min(4, min(phase, state.timings["nREFI"] - phase) // 128))
        for key, remaining in desired_remaining.items():
            if key.split(":")[0].startswith("b"):
                bank = int(key.split(":")[0][1:])
                if desired_rows.get(bank) is not None and any(decode(r.address)[0] == bank for b in candidate for r in b.requests):
                    score += int(elapsed >= remaining)
        request_count = sum(len(b.requests) for b in candidate)
        # Prefer a high state-match density, then lower context cost.  Raw
        # score rewarded every extra request and made full history dominate.
        return (-score / max(1, request_count), request_count,
                tuple(b.block_id for b in candidate))
    candidates.sort(key=rank)
    rng = random.Random(seed)
    # Stable seeded tie ordering, without changing the state-match ranking.
    grouped = {}
    for candidate in candidates:
        grouped.setdefault(rank(candidate)[:2], []).append(candidate)
    ordered = []
    for key in sorted(grouped):
        group = grouped[key]
        rng.shuffle(group)
        ordered.extend(group)
    yield from ordered


def suffix_replay_signature(trace, suffix: SemanticBlock, boundary_cycle: int,
                            request_start: int) -> tuple:
    """Ordered, request-ID-linked CAS and completion observations for the suffix.

    The signature is deliberately independent of how many prefix commands a
    candidate had: only suffix request IDs are normalized to suffix order.
    """
    from ..points import CAS_COMMANDS, _command_events
    completion_events = {e.payload.get("request_id"): e for e in trace.events
                         if (e.kind == "completed" or
                             e.kind == "rtl_event" and e.payload.get("kind") == "write_interface_completed")
                         and "request_id" in e.payload}
    cas_by_request = {}
    for command in _command_events(trace):
        if command["cmd"] not in CAS_COMMANDS:
            continue
        rid = command.get("request_id")
        if rid is None:
            continue
        bank = int(command["bank"])
        cas_by_request[rid,command.get("beat_index",0)] = (bank, int(command["row"]),
                               "READ" if command["cmd"].startswith("RD") else "WRITE",
                               command["cmd"], int(command["cycle"]))
    result = []
    from ..ir import WorkloadIR
    requests=[r for b in suffix.blocks for r in b.requests] if isinstance(suffix,WorkloadIR) else suffix.requests
    for offset,request in enumerate(requests):
        rid = request_start + offset
        completed = completion_events.get(rid)
        for beat in range(request.burst_length):
            command = cas_by_request.get((rid,beat))
            identity=offset if request.burst_length==1 else (offset,beat)
            if command is None or completed is None:
                result.append((identity, "unserved"))
            else:
                bank, row, direction, command_name, cas_cycle = command
                result.append((identity, bank, row, direction, command_name,
                               cas_cycle - boundary_cycle, completed.cycle - boundary_cycle))
    return tuple(result)


def retains_suffix(reference: tuple, replay: tuple, *, latency_tolerance: int) -> bool:
    if len(reference) != len(replay) or not reference:
        return False
    if len(reference[0]) == len(replay[0]) == 5:
        return all(a[:4] == b[:4] and abs(a[4] - b[4]) <= latency_tolerance
                   for a, b in zip(reference, replay))
    return all(len(a) == len(b) == 7 and a[:5] == b[:5] and
               abs(a[5] - b[5]) <= latency_tolerance and
               abs(a[6] - b[6]) <= latency_tolerance for a, b in zip(reference, replay))
