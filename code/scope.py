"""Complete DDR controller coverage catalogue and platform evaluation."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import replace
from contextvars import ContextVar
from bisect import bisect_right, bisect_left
import json
from pathlib import Path

from . import coverage_model as core
from .contracts import PointHit
from .points import CAS_COMMANDS, _command_events, _facts

ROOT = core.ROOT
OUT = ROOT / "benchmark"
_evaluation_cache = ContextVar("scope_evaluation_cache", default=None)

# These scenarios use accepted UI transactions, independent pin commands and
# byte-scoreboard provenance. Internal FIFO/scheduler scenarios are separate.
MIG_NATIVE_SCENARIOS = {
    "mapping.all_banks", "mapping.all_bg", "mapping.column_boundary",
    "mapping.row_boundary", "mapping.address_alias",
    "row_policy.precharge_all", "initialization.ready_first_access",
    "flow.request_stability", "flow.wdf_stability", "flow.saturation_drain",
    "maintenance.idle_refresh", "maintenance.all_banks_close",
    "history.mask_refresh_raw", "history.repeated_recovery",
    "reliability.deadline",
    "maintenance.due_under_load",
    "history.queue_full_refresh",
    "history.multi_source_conflict", "interface.burst_lengths",
    "data.reordered_response",
    "queue.read_write_compete",
    "maintenance.cadence",
    "scheduling.hit_stream_old_conflict", "scheduling.read_starvation",
    "scheduling.write_starvation", "scheduling.priority_command",
    "maintenance.defer_pullin", "history.auto_precharge_refresh",
    "history.old_request_maintenance",
}


def _indexed(trace):
    cache = _evaluation_cache.get()
    if cache is not None and id(trace) in cache:
        return cache[id(trace)][1]
    requests = {e.payload["request_id"]: e for e in trace.events if e.kind=="request"}
    completed = {}
    for e in trace.events:
        if e.kind=="completed" or e.payload.get("kind")=="write_interface_completed":
            completed.setdefault(e.payload["request_id"], e.cycle)
    queues = [e for e in trace.events if e.kind=="queue"]
    lifecycle=sorted((e for e in trace.events if e.kind in {"request","completed"}
                      or e.payload.get("kind")=="write_interface_completed"),key=lambda e:e.cycle)
    pending_ticks=[];pending_members=[];active={};index=0
    while index<len(lifecycle):
        cycle=lifecycle[index].cycle;end=index+1
        while end<len(lifecycle) and lifecycle[end].cycle==cycle:
            end+=1
        group=lifecycle[index:end]
        for e in group:
            if e.kind=="request":active[e.payload["request_id"]]=e
        for e in group:
            if e.kind=="completed" or e.payload.get("kind")=="write_interface_completed":active.pop(e.payload["request_id"],None)
        pending_ticks.append(cycle);pending_members.append(tuple(active.values()));index=end
    data = {"requests":requests,"completed":completed,"queues":queues,
            "queue_cycles":[e.cycle for e in queues],
            "pending_ticks":pending_ticks,"pending_members":pending_members}
    if cache is not None:
        cache[id(trace)] = (trace, data)
    return data


def catalogue():
    model = core.catalogue()
    model["schema_version"] = "ddr4-verification-scope"
    model["policy"]["admission"] = "verification scope, not search difficulty or method outcome"
    model["split_policy"] = "all implemented platform points are available to search feedback and suite selection"
    def add(name, family, behavior, pred, platforms=core.PLATFORMS, observation="complete command bus plus accepted request identity"):
        model["items"].append({"id": "" + name, "family": family, "level": "interaction",
            "behavior": behavior, "trigger": behavior, "predicate": pred,
            "observation": observation, "correctness": "independent lifecycle, timing and data oracles; trigger is not a correctness verdict",
            "source_ids": ["ramulator", "litedram", "opendram"],
            "applicability": "DDR4 active configuration; explicitly declared monitor fields",
            "split": "public",
            "platforms": {p: {"status": "implemented" if p in platforms else "execution_or_observation_gap",
                "reason": "executable interaction predicate; reachability evidence separate" if p in platforms else "retained requirement; no unsupported projection to another platform"} for p in core.PLATFORMS}})
    # Same-bank histories have actual hardware state semantics, not input tags.
    histories = [("miss", "hit", "hit", "conflict"), ("conflict", "hit", "conflict", "hit"),
        ("hit", "conflict", "conflict", "hit"), ("conflict", "hit", "hit", "conflict"),
        ("hit", "conflict", "hit", "conflict", "hit"),
        ("conflict", "hit", "conflict", "hit", "conflict"),
        ("hit", "hit", "conflict", "hit", "hit", "conflict") ]
    for labels in histories:
        add("history." + "_".join(labels), "history", "Consecutive same-bank served history: " + " -> ".join(labels),
             {"type": "bank_service_sequence", "values": list(labels)})
    for direction in ("RD_WR_RD", "WR_RD_WR", "RD_RD_WR_WR_RD", "WR_WR_RD_RD_WR"):
        for scope in ("same_bank", "same_bg", "diff_bg"):
            add("turnaround." + direction.lower() + "." + scope, "turnaround",
                "Consecutive actual CAS direction history " + direction + " with each adjacent pair in " + scope,
                 {"type": "interaction_cas_history", "directions": direction.split("_"), "scope": scope})
    for relation in ("same_row_columns", "hit_conflict_return", "bg_roundtrip", "bank_row_cross"):
        add("service." + relation, "mapping", "Actual controller CAS coordinate relation: " + relation,
             {"type": "interaction_service_relation", "relation": relation})
    for before in ("RD", "WR"):
        for after in ("RD", "WR"):
            for condition in ("pending", "write_drain", "both_queues"):
                add(f"refresh.{before.lower()}_{condition}_{after.lower()}", "maintenance",
                    f"Same-rank {before}, REF with {condition}, then {after}; CAS bracket within 2048 CK",
                    {"type": "interaction_refresh_context", "before": before, "after": after, "condition": condition},
                     ("ramulator2",))
    for op in ("READ", "WRITE"):
        for refreshes in (1, 2):
            add(f"history.{op.lower()}_survives_{refreshes}_refresh", "history",
                f"Accepted {op} remains outstanding across {refreshes} same-rank REF and actually completes",
                {"type": "interaction_pending_refresh", "op": op, "minimum": refreshes}, ("ramulator2", "opendram"))
    for scenario in ("both_nonempty", "full_then_release", "drain_roundtrip", "full_during_refresh",
                     "blocked_across_mode", "blocked_across_refresh", "read_pending_write_service", "write_pending_read_service"):
        add("queue." + scenario, "queue", "Native queue/flow temporal interaction: " + scenario,
            {"type": "interaction_queue_interaction", "scenario": scenario}, ("ramulator2",),
            observation="native capacities, occupancy/mode snapshots, accepted/completed IDs and commands")
    for op in ("READ", "WRITE", "ANY"):
        for minimum in (4, 8, 16, 32):
            add(f"outstanding.{op.lower()}_{minimum}", "queue",
                f"At least {minimum} actual accepted unresolved {op} transactions, not configured capacity",
                {"type": "interaction_outstanding", "op": op, "minimum": minimum}, ("ramulator2", "opendram"))
    for scenario in ("hit_competes_miss", "multiple_eligible", "older_bypassed", "aged_selected", "competing_banks"):
        add("scheduler." + scenario, "scheduling", "Observed request scheduler population, selection and actual service: " + scenario,
            {"type": "interaction_od_scheduler", "scenario": scenario}, ("opendram",),
            observation="native request enqueue/candidate/select and command FIFO linked to independent pin CAS")
    for scenario in ("multi_source_burst_stall", "same_address_outstanding", "read_write_outstanding",
                     "refresh_with_stalled_response", "burst_mask_readback", "burst_lengths_4_8",
                     "dependency_refresh", "stall_then_all_drained"):
        add("axi." + scenario, "interface", "Transaction/beat and independently observed response composition: " + scenario,
            {"type": "interaction_axi_interaction", "scenario": scenario}, ("opendram",),
            observation="AW/W/B/AR/R pins, full identities, burst/beat payloads, byte scoreboard and REF")
    for scenario in ("masked_rewrite_after_reset", "read_write_after_reset", "zq_read_recovery", "zq_write_recovery"):
        add("mig." + scenario, "initialization" if "reset" in scenario else "maintenance",
            "Observed native MIG epoch/maintenance composition: " + scenario,
            {"type": "interaction_mig_interaction", "scenario": scenario}, ("vivado_xsim_mig",))
    # Application-shaped programs are not imported application traces. Coverage
    # requires actual CAS behavior; the producer-size provenance gap stays open.
    for pattern in ("sequential_columns", "strided_banks", "hot_cold_return", "read_write_copy"):
        add("application_shape." + pattern, "history", "Actual CAS service shape: " + pattern +
            ("; source RD, destination WR, destination RD" if pattern == "read_write_copy" else ""),
            {"type": "interaction_service_relation", "relation": pattern})
    for item in model["items"]:
        item["split"] = "public"
    assert len({i["id"] for i in model["items"]}) == len(model["items"])
    return model


def configured_model(platform, config):
    model = core.configured_model(platform, config, catalogue())
    # Applicability is fixed from the active backend configuration.  A missing
    # replay is not evidence of unsupported behavior, but a command/observation
    # that the selected harness cannot express must not remain in the formal
    # denominator as ``implemented``.
    for item in model["items"]:
        pid = item["id"]
        predicate = item.get("predicate") or {}
        mapping = item["platforms"][platform]
        if pid in set(config.get("unreachable_timing_boundaries", ())):
            mapping.update(
                status="configuration_not_applicable",
                reason=("current generated controller emits legal commands on a 4-CK tick/slot grid; "
                        "the first nominal timing-boundary interval is unreachable in this active configuration"),
            )
        if pid in {"command.rda", "command.wra",
                   "row_policy.read_auto_precharge", "row_policy.write_auto_precharge"}:
            if not (config.get("auto_precharge", False) or config.get("transaction_auto_precharge", False)):
                mapping.update(
                    status="configuration_not_applicable",
                    reason="active configuration has no state-consistent auto-precharge command variant",
                )
        if platform == "ramulator2" and pid in {"queue.priority_len_4", "queue.priority_len_8"}:
            mapping.update(
                status="configuration_not_applicable",
                reason="active harness has no priority-request input; AllBank refresh emits at most one native maintenance request",
            )
        if predicate.get("type") == "interaction_outstanding":
            limits = config.get("outstanding_per_source")
            if platform == "ramulator2":
                if predicate.get("op") == "READ":
                    capacity = int(config.get("read_buffer_size", 0))
                elif predicate.get("op") == "WRITE":
                    capacity = int(config.get("write_buffer_size", 0))
                else:
                    capacity = int(config.get("read_buffer_size", 0)) + int(config.get("write_buffer_size", 0))
            elif isinstance(limits, int):
                capacity = limits
            elif isinstance(limits, list):
                capacity = sum(int(value) for value in limits)
            else:
                capacity = 0
            if int(predicate.get("minimum", 0)) > capacity:
                mapping.update(
                    status="configuration_not_applicable",
                    reason=f"declared outstanding threshold exceeds active capacity {capacity}",
                )
        if platform == "opendram" and pid.startswith("opendram."):
            mapping.update(
                status="implemented" if config.get("native_fcov_observations") else "driver_monitor_gap",
                reason="passive RTL FCOV hooks in the isolated source build" if config.get("native_fcov_observations") else
                       "current hashed harness does not expose the named local FCOV observation key",
            )
            if config.get("native_fcov_observations") and pid == "opendram.cas_slot0":
                mapping.update(status="configuration_not_applicable",
                    reason="command_scheduler assigns slots 0/1 to PRE, slot 2 to CAS and slot 3 to ACT; CAS cannot occupy slot 0")
            if config.get("native_fcov_observations") and pid == "opendram.zq_ack":
                mapping.update(status="configuration_not_applicable",
                    reason="active generated mem_intfc ties OpenDRAM zq_req to zero; zq_ack belongs to the unconnected user-maintenance path")
    if platform == "opendram" and config.get("native_observations"):
        scenarios = {"mapping.all_banks", "mapping.all_bg", "mapping.row_boundary",
                     "mapping.column_boundary", "mapping.address_alias",
                     "row_policy.precharge_all", "maintenance.all_banks_close",
                     "maintenance.idle_refresh", "history.mask_refresh_raw",
                     "history.repeated_recovery", "reliability.deadline",
                     "interface.burst_lengths", "interface.id_wrap", "interface.burst_4k",
                     "data.reordered_response", "flow.saturation_drain",
                     "maintenance.due_under_load", "history.queue_full_refresh"}
        for item in model["items"]:
            pid = item["id"]; p = item.get("predicate") or {}
            mapping = item["platforms"][platform]
            if pid in scenarios:
                item["predicate"] = {"type": "interaction_native_scenario", "scenario": pid}
                mapping.update(status="implemented", reason="matched AXI lifecycle, byte scoreboard, independent pin commands and passive native queue snapshots")
            if (p.get("type") == "queue_depth" and p.get("field") != "priority_len" or
                pid in {"queue.both_nonempty", "queue.full_then_release", "queue.full_during_refresh",
                        "queue.blocked_across_refresh", "queue.read_pending_write_service", "queue.write_pending_read_service",
                        "flow.request_blocked", "flow.accept_after_block", "mig.read_scoreboard_trigger"} or
                p.get("type") == "interaction_refresh_context" and p.get("condition") in {"pending", "both_queues"} or
                pid.startswith("history.read_survives_") or pid.startswith("history.write_survives_")):
                mapping.update(status="implemented", reason="per-bank FRFCFS resident READ/WRITE slots and scheduled active slots; accepted AXI identities and responses; pin REF")
            if (p.get("field") == "priority_len" or pid in {"queue.enter_read_mode",
                "queue.enter_write_drain", "queue.write_high_low", "queue.drain_roundtrip",
                "queue.blocked_across_mode", "maintenance.pending_drain_overlap", "history.refresh_drain_conflict"} or
                p.get("type") == "interaction_refresh_context" and p.get("condition") == "write_drain"):
                mapping.update(status="configuration_not_applicable", reason="FRFCFS uses shared per-bank request slots, without a priority-request FIFO or watermark read/write-drain mode")
    for item in model["items"]:
        if (item.get("predicate") or {}).get("type") == "interaction_mig_interaction":
            active = ((int(config.get("reset_after_requests", -1)) >= 0 or config.get("runtime_reset_actions")) if "reset" in item["id"] else
                      (config.get("user_maintenance_actions") or config.get("user_maintenance") or
                       int(config.get("maintenance_at_ui", -1)) >= 0 and config.get("maintenance_kind") == "zq"))
            if not active:
                item["platforms"][platform].update(status="configuration_not_applicable", reason="requires predeclared reset or user-managed ZQ variant")
    if platform == "vivado_xsim_mig" and config.get("native_observations"):
        for item in model["items"]:
            pid = item["id"]
            if pid == "row_policy.policy_close_idle":
                item["platforms"][platform].update(
                    status="configuration_not_applicable",
                    reason="generated Group FSM retains an idle open row; explicit PRE requires a pending row conflict, while refresh and auto-precharge are evaluated separately")
            if pid in {"queue.full_release", "queue.simultaneous_push_pop", "queue.pointer_wrap",
                       "queue.full_then_release", "queue.full_during_refresh",
                       "scheduling.bank_arbitration", "scheduler.multiple_eligible",
                       "scheduler.older_bypassed", "scheduler.aged_selected", "scheduler.competing_banks",
                       "scheduler.hit_competes_miss", "scheduling.hit_over_miss",
                       "scheduling.ready_over_blocked"}:
                item["predicate"] = {"type": "interaction_native_scenario", "scenario": pid}
                item["platforms"][platform].update(status="implemented",
                    reason="actual Group FSM FIFO and combinational arbiter; accepted identity and independent pin CAS checked")
            if (pid.startswith("queue.") and item["predicate"] and
                item["predicate"]["type"] == "queue_depth" and
                item["predicate"].get("field") != "priority_len") or pid == "queue.both_nonempty":
                item["platforms"][platform].update(status="implemented",
                    reason="observed READ/WRITE populations of shared Group transaction FIFOs and valid CAS FIFO entries")
            if pid in {"queue.enter_read_mode", "queue.enter_write_drain",
                       "maintenance.pending_drain_overlap", "queue.drain_roundtrip",
                       "queue.blocked_across_mode", "queue.write_high_low",
                       "history.refresh_drain_conflict",
                       "history.backpressure_turnaround"} or (
                    pid.startswith("refresh.") and "_write_drain_" in pid):
                item["platforms"][platform].update(status="configuration_not_applicable",
                    reason="generated mc_rd_wr assigns readMode=0; Group FIFOs share READ/WRITE storage without watermark write-drain switching; separate UI buffers require their own occupancy observations")
            if pid in MIG_NATIVE_SCENARIOS:
                item["predicate"] = {"type": "interaction_native_scenario", "scenario": pid}
                item["platforms"][platform].update(status="implemented",
                    reason="native UI, independent command bus and byte-scoreboard provenance")
            if pid in {"initialization.reset_outstanding","initialization.reset_maintenance"} and config.get("reset_mode") == ("outstanding" if pid.endswith("outstanding") else "maintenance"):
                item["predicate"]={"type":"interaction_native_scenario","scenario":pid}
                item["platforms"][platform].update(status="implemented",reason="system reset interrupts native requests/maintenance; cancellation IDs and post-calibration checked readback")
            if pid == "initialization.before_ready" and config.get("pre_ready_probe") and config.get("interface") != "axi4":
                item["predicate"] = {"type": "interaction_native_scenario", "scenario": pid}
                item["platforms"][platform].update(status="implemented",
                    reason="first request offered during calibration; actual app_en/app_rdy sampling, subsequent acceptance and independent pin service")
            if pid.startswith("outstanding.") and (item["predicate"]["op"] != "WRITE" or config.get("interface") == "axi4"):
                item["platforms"][platform].update(status="implemented",
                    reason="actual native accepted/unresolved transactions; configured UI admission limit")
                if item["predicate"]["minimum"] > sum(config["outstanding_per_source"]):
                    item["platforms"][platform].update(status="configuration_not_applicable",
                        reason="threshold exceeds configured native UI admission limit")
            if pid.startswith("history.read_survives_") or pid.startswith("refresh.") and "_pending_" in pid:
                item["platforms"][platform].update(status="implemented",
                    reason="matched native read completion and pin REF; pending requires no queue projection")
            if pid.startswith("refresh.") and "_both_queues_" in pid:
                item["platforms"][platform].update(
                    status="implemented",
                    reason="independent UI read/write buffer reservations sampled at actual same-rank REF")
            if pid.startswith("history.write_survives_") and config.get("interface") == "axi4":
                item["platforms"][platform].update(status="implemented",reason="matched AXI B completion and independently observed REF")
            if pid in {"queue.blocked_across_refresh", "queue.read_pending_write_service", "queue.write_pending_read_service"}:
                item["platforms"][platform].update(status="implemented",
                    reason="UI acceptance/completion and pin service; no FIFO occupancy inference")
            if config.get("interface") == "axi4":
                if pid == "interface.width_cdc" and int(config.get("axi_data_width",64)) != 64:
                    item["predicate"] = {"type":"interaction_native_scenario","scenario":pid}
                    item["platforms"][platform].update(status="implemented", reason="vendor AXI upsizer; matched narrow beats, native accepts, pin CAS and byte scoreboard")
                if pid == "interface.source_fairness":
                    item["predicate"] = {"type": "interaction_native_scenario", "scenario": pid}
                    item["platforms"][platform].update(status="implemented", reason="actual per-source offers, AW/AR acceptance and completion; declared test deadline, hot/sparse contention")
                if pid in {"interface.id_wrap", "interface.burst_4k"}:
                    item["predicate"] = {"type": "interaction_native_scenario", "scenario": pid}
                    item["platforms"][platform].update(
                        status="implemented",
                        reason="actual AXI address/ID/length, matched responses and independent data checks")
                if pid.startswith("axi.") or pid in {"interface.multi_source", "interface.same_id_order", "interface.different_id_reorder",
                        "flow.request_stability", "flow.wdf_stability", "flow.response_stall", "flow.response_resume"}:
                    original = next(i for i in catalogue()["items"] if i["id"] == pid)
                    item["predicate"] = original["predicate"]
                    item["platforms"][platform].update(status="implemented",reason="vendor AXI frontend; independent AW/W/B/AR/R identity, beat, stability and data checks")
                if pid == "flow.independent_aw_w":
                    item["platforms"][platform].update(status="implemented",reason="actual independent AW/W handshakes and byte scoreboard")
            elif pid in {"interface.burst_lengths", "interface.id_wrap", "data.reordered_response", "history.multi_source_conflict"}:
                item["platforms"][platform].update(status="configuration_not_applicable",reason="requires AXI multi-source/transaction frontend")
    if platform == "vivado_xsim_mig" and (config.get("user_maintenance") or config.get("user_maintenance_actions")):
        for item in model["items"]:
            if item["id"] in {"maintenance.manual_refresh","maintenance.zq_traffic","mig.zq_read_recovery","mig.zq_write_recovery"}:
                item["platforms"][platform].update(status="implemented",reason="fragment REF/ZQ request, acknowledgement and independent pin command; tREFI=0 configuration")
            if config.get("user_maintenance") and item["predicate"] and item["predicate"]["type"] == "refresh_count":
                item["platforms"][platform].update(status="configuration_not_applicable",reason="user-managed REF configuration disables autonomous refresh")
            if config.get("user_maintenance") and item["id"] == "maintenance.cadence":
                item["platforms"][platform].update(
                    status="configuration_not_applicable",
                    reason="user-managed tREFI=0 configuration has no autonomous refresh cadence")
    return model


def _requests(trace):
    core._stream(trace, "request")
    if "completed" not in trace.metadata.get("streams_native", []):
        raise KeyError("complete matched completion stream")
    return _indexed(trace)["requests"]


def _pending_at(trace, cycle, op="ANY"):
    requests = _requests(trace)
    data=_indexed(trace)
    index=bisect_right(data["pending_ticks"],cycle)-1
    return [e for e in data["pending_members"][index] if op=="ANY" or e.payload["op"]==op] if index>=0 else []


def _scope(a, b, scope):
    return a["rank"] == b["rank"] and (a["bank"] == b["bank"] if scope == "same_bank" else
        a["bank"] // 4 == b["bank"] // 4 if scope == "same_bg" else a["bank"] // 4 != b["bank"] // 4)


def predicate(trace, p):
    kind = p["type"]
    if not kind.startswith("interaction_"):
        return core.predicate(trace, p)
    if kind == "interaction_outstanding":
        _requests(trace)
        pending, count = {}, 0
        for e in trace.events:
            if e.kind == "request": pending[e.payload["request_id"]] = e.payload["op"]
            elif e.kind == "completed" or e.payload.get("kind")=="write_interface_completed": pending.pop(e.payload["request_id"], None)
            else: continue
            count += sum(p["op"] == "ANY" or op == p["op"] for op in pending.values()) >= p["minimum"]
        return count
    if kind == "interaction_od_scheduler":
        raise KeyError("validated request-scheduler service-link report; evaluate with evidence directory")
    if kind == "interaction_axi_interaction":
        return _axi(trace, p["scenario"])
    if kind == "interaction_mig_interaction":
        return _mig(trace, p["scenario"])
    if kind == "interaction_native_scenario":
        return _native_scenario(trace, p["scenario"])
    core._stream(trace, "command")
    commands = _command_events(trace)
    facts = _facts(commands)
    cas = facts["cas"]
    if kind == "interaction_cas_history":
        n = len(p["directions"])
        return sum(all(c["cmd"].startswith(d) for c, d in zip(cas[i:i+n], p["directions"])) and
                   all(_scope(a, b, p["scope"]) for a, b in zip(cas[i:i+n], cas[i+1:i+n])) for i in range(len(cas)-n+1))
    if kind == "interaction_service_relation":
        return _relations(cas, p["relation"])
    if kind == "interaction_pending_refresh":
        requests = _requests(trace)
        completions = {e.payload["request_id"]: e.cycle for e in trace.events if e.kind == "completed"}
        return sum(e.payload["op"] == p["op"] and rid in completions and
            sum(e.cycle < ref["cycle"] < completions[rid] and
                ref["rank"]==e.payload.get("rank",0) for ref in facts["refs"]) >= p["minimum"] for rid,e in requests.items())
    if kind == "interaction_refresh_context":
        if p["condition"] != "pending" and "queue" not in trace.metadata.get("streams_native", []): raise KeyError("native queue snapshots")
        queues = [e for e in trace.events if e.kind == "queue"]
        count = 0
        for ref in facts["refs"]:
            before = next((c for c in reversed(cas) if c["rank"] == ref["rank"] and c["cycle"] < ref["cycle"]), None)
            after = next((c for c in cas if c["rank"] == ref["rank"] and c["cycle"] > ref["cycle"]), None)
            q = next((e.payload for e in reversed(queues) if e.cycle <= ref["cycle"]), None)
            if q is None and p["condition"] != "pending": raise KeyError("queue state at REF")
            if p["condition"] == "pending":
                cond = bool(_pending_at(trace, ref["cycle"]))
            elif p["condition"] == "write_drain":
                cond = q["write_mode"]
            elif trace.backend_id == "vivado_xsim_mig":
                cond = q["ui_read_reserved"] > 0 and q["ui_write_reserved"] > 0
            else:
                cond = q["read_len"] > 0 and q["write_len"] > 0
            count += bool(cond and before and after and before["cmd"].startswith(p["before"]) and after["cmd"].startswith(p["after"]) and
                          ref["cycle"] - before["cycle"] <= 2048 and after["cycle"] - ref["cycle"] <= 2048)
        return count
    if kind == "interaction_queue_interaction":
        return _queue(trace, p["scenario"], facts)
    raise ValueError("unknown interaction predicate: " + kind)


def _relations(cas, relation):
    n = 4 if relation in {"same_row_columns", "sequential_columns", "strided_banks", "bank_row_cross"} else 3
    count = 0
    for i in range(len(cas)-n+1):
        c = cas[i:i+n]
        if len({x["rank"] for x in c}) != 1: continue
        banks, rows, cols = ([x.get(k, 0) for x in c] for k in ("bank", "row", "col"))
        if relation in {"same_row_columns", "sequential_columns"}:
            ok = len(set(banks)) == len(set(rows)) == 1 and len(set(cols)) == n
            if relation == "sequential_columns": ok = ok and len({b-a for a,b in zip(cols,cols[1:])}) == 1 and cols[1] > cols[0]
        elif relation == "strided_banks": ok = len(set(banks)) == n and len({b-a for a,b in zip(banks,banks[1:])}) == 1
        elif relation == "bank_row_cross": ok = len(set(banks)) == 2 and len(set(rows)) == 2 and len(set(zip(banks,rows))) == 4
        elif relation == "bg_roundtrip": ok = banks[0]//4 == banks[2]//4 != banks[1]//4
        elif relation == "hit_conflict_return": ok = len(set(banks)) == 1 and rows[0] == rows[2] != rows[1]
        elif relation == "hot_cold_return": ok = (banks[0],rows[0]) == (banks[2],rows[2]) != (banks[1],rows[1])
        elif relation == "read_write_copy": ok = c[0]["cmd"].startswith("RD") and c[1]["cmd"].startswith("WR") and c[2]["cmd"].startswith("RD") and (banks[1],rows[1],cols[1]) == (banks[2],rows[2],cols[2]) != (banks[0],rows[0],cols[0])
        else: raise ValueError(relation)
        count += bool(ok)
    return count


def _queue(trace, scenario, facts):
    if scenario not in {"blocked_across_refresh", "read_pending_write_service", "write_pending_read_service"} and "queue" not in trace.metadata.get("streams_native", []): raise KeyError("native queue snapshots")
    queues = _indexed(trace)["queues"]
    if scenario == "both_nonempty": return sum(e.payload["read_len"] > 0 and e.payload["write_len"] > 0 for e in queues)
    if scenario in {"full_then_release", "full_during_refresh"} and any("shared_queues" in e.payload for e in queues):
        if scenario == "full_then_release":
            full = set(); count = 0
            for e in queues:
                for q in e.payload["shared_queues"]:
                    if q["full"]: full.add(q["id"])
                    elif q["id"] in full:
                        count += 1; full.remove(q["id"])
            return count
        return sum(any(q["full"] for q in sample.payload["shared_queues"])
                   for r in facts["refs"]
                   for sample in [next((e for e in reversed(queues) if e.cycle <= r["cycle"]), None)]
                   if sample is not None)
    if scenario == "full_then_release":
        minimum={"read_len":float("inf"),"write_len":float("inf")};count=0
        end=len(queues)
        while end:
            start=end-1
            while start and queues[start-1].cycle==queues[end-1].cycle:
                start-=1
            for e in queues[start:end]:
                count+=sum(e.payload[f]==e.payload[m] and minimum[f]<e.payload[m]
                           for f,m in (("read_len","read_max"),("write_len","write_max")))
            for e in queues[start:end]:
                for f in minimum:
                    minimum[f]=min(minimum[f],e.payload[f])
            end=start
        return count
    if scenario == "drain_roundtrip":
        stage = 0
        for e in queues:
            mode = e.payload["write_mode"]
            if stage == 0 and not mode: stage = 1
            elif stage == 1 and mode: stage = 2
            elif stage == 2 and not mode: return 1
        return 0
    if scenario == "full_during_refresh":
        cycles=_indexed(trace)["queue_cycles"];count=0
        for r in facts["refs"]:
            stop=bisect_right(cycles,r["cycle"])
            start=bisect_left(cycles,cycles[stop-1]) if stop else 0
            count+=any(q.payload[f]==q.payload[m] for q in queues[start:stop]
                       for f,m in (("read_len","read_max"),("write_len","write_max")))
        return count
    if scenario in {"read_pending_write_service", "write_pending_read_service"}:
        op,cmd = ("READ","WR") if scenario.startswith("read") else ("WRITE","RD")
        return sum(c["cmd"].startswith(cmd) and bool(_pending_at(trace,c["cycle"],op)) for c in facts["cas"])
    blocked = {}
    count = 0
    for e in trace.events:
        if e.kind == "backpressure": blocked.setdefault(e.payload["request_id"],e.cycle)
        elif e.kind == "request" and e.payload["request_id"] in blocked:
            start = blocked.pop(e.payload["request_id"])
            if scenario == "blocked_across_refresh": count += any(start < r["cycle"] < e.cycle for r in facts["refs"])
            else:
                q = [x.payload["write_mode"] for x in queues if start <= x.cycle <= e.cycle]
                count += any(a != b for a,b in zip(q,q[1:]))
    return count


def _axi(trace, scenario):
    if trace.metadata.get("axi_lifecycle",{}).get("status") != "pass": raise KeyError("complete AXI lifecycle")
    requests = _requests(trace)
    stalls = [e for e in trace.events if e.payload.get("key") == "od:axi:pin:stall"]
    bursts = [e for e in requests.values() if e.payload.get("burst_length",1)>1]
    if scenario == "burst_lengths_4_8": return int({4,8}.issubset({e.payload.get("burst_length",1) for e in bursts}))
    if scenario == "stall_then_all_drained": return int(bool(stalls) and not _pending_at(trace,trace.payload_cycles))
    if scenario == "refresh_with_stalled_response":
        core._stream(trace,"command")
        # A stall is a sampled UI cycle; overlap requires REF inside that UI interval.
        return sum(any(e.cycle <= r.cycle < e.cycle+4 for e in stalls if e.payload["channel"] in {"R","B"}) for r in trace.events if r.kind=="REF")
    if scenario in {"burst_mask_readback","dependency_refresh"}:
        if "data_scoreboard" not in trace.metadata: raise KeyError("byte scoreboard")
        checked=[e for e in trace.events if e.kind in {"completed","read_beat"} and e.payload.get("checked")==1 and e.payload.get("match")==1]
        count=0
        for read in checked:
            rid=read.payload["request_id"]; req=requests[rid]
            if "write_dependencies" not in read.payload:
                raise KeyError("checked read byte-scoreboard write provenance")
            for dependency in read.payload["write_dependencies"]:
                wr=requests.get(dependency["request_id"])
                if wr is None or wr.payload["op"]!="WRITE" or dependency["cycle"]>=req.cycle: continue
                if scenario=="burst_mask_readback":
                    beat_bytes = (trace.metadata.get("controller_config",{}).get("axi_data_width",64)//8
                                  if trace.backend_id == "vivado_xsim_mig" else 64)
                    full_mask = (1 << beat_bytes)-1
                    count += wr in bursts and 0 < dependency["byte_enable"] < full_mask
                else:
                    services=[c for c in trace.events if c.kind in {"WR","WRA"}
                              and c.payload.get("request_id")==dependency["request_id"]
                              and c.payload.get("beat_index",0) <= dependency.get("beat_index",0) <
                                  c.payload.get("beat_index",0) + (64//trace.metadata.get("controller_config",{}).get("axi_data_width",64)
                                      if trace.backend_id == "vivado_xsim_mig" else 1)]
                    count += any(max(dependency["cycle"],c.cycle)<r.cycle<req.cycle and
                                 r.payload.get("rank",0)==c.payload.get("rank",0)
                                 for c in services for r in trace.events if r.kind=="REF")
        return count
    count=0
    for e in requests.values():
        pending=[x for x in _pending_at(trace,e.cycle) if x.payload["request_id"]!=e.payload["request_id"]]
        if scenario=="same_address_outstanding": count += any(x.payload["address"]==e.payload["address"] for x in pending)
        elif scenario=="read_write_outstanding": count += any(x.payload["op"]!=e.payload["op"] for x in pending)
        elif scenario=="multi_source_burst_stall":
            count += e in bursts and any(x.payload["source_id"]!=e.payload["source_id"] for x in pending) and any(e.cycle<=s.cycle and e in _pending_at(trace,s.cycle) for s in stalls)
    return count


def _native_scenario(trace, scenario):
    """Native-interface scenarios; every hit comes from executed events."""
    from .addressing import decode
    core._stream(trace, "command")
    requests = _requests(trace)
    data = _indexed(trace)
    commands = _command_events(trace)
    facts = _facts(commands)
    cas = facts["cas"]
    geometry = trace.metadata.get("geometry", {"bank_groups": 4, "banks_per_group": 4, "rows": 32768, "columns": 128})
    checked = [e for e in trace.events if e.kind == "completed" and
               e.payload.get("checked") == 1 and e.payload.get("match") == 1]
    checked_ids = {e.payload["request_id"] for e in checked}
    verified = [c for c in cas if c.get("request_id") in checked_ids]
    if scenario in {"initialization.reset_outstanding","initialization.reset_maintenance"}:
        if not requests and not any(e.payload.get("kind")=="reset_interrupted" for e in trace.events): return 0
        reset=core._reset_report(trace)
        if reset["status"] != "pass": raise KeyError("validated interrupted reset")
        interruptions=[e for e in trace.events if e.payload.get("kind")=="reset_interrupted"]
        recovery=[e for e in trace.events if e.payload.get("kind")=="reset_recovered"]
        return int(bool(interruptions) and bool(recovery) and any(e.cycle>recovery[-1].cycle for e in checked) and
                   (bool(reset["cancelled"]) if scenario.endswith("outstanding") else interruptions[0].payload["maintenance_busy"]==1))
    if scenario == "interface.width_cdc":
        if not requests: return 0
        if trace.metadata.get("axi_lifecycle",{}).get("status") != "pass": raise KeyError("AXI lifecycle")
        width = trace.metadata["controller_config"]["axi_data_width"]
        if width == 64: return 0
        if trace.metadata.get("data_scoreboard",{}).get("status") != "pass": raise KeyError("checked conversion data")
        return int(bool(checked) and bool(cas) and all(c.get("native_request_id") is not None for c in cas))
    if scenario in {"scheduling.hit_stream_old_conflict", "history.old_request_maintenance"}:
        count = 0
        hit_events = [(e.cycle,p["request_id"]) for e in trace.events if e.kind == "scheduler" and
                      e.payload.get("path") == "native_cas" for p in e.payload["candidates"]
                      if p["selected"] and p["hit"]]
        hit_cycles = [cycle for cycle,_ in hit_events]
        for c in cas:
            rid = c.get("request_id"); request = requests.get(rid)
            if request is None or rid not in data["completed"]:
                continue
            # A competing hit must be independently observed at the actual CAS
            # arbitration; a same-row input address alone is not a row hit.
            hits = [other for _,other in hit_events[bisect_right(hit_cycles,request.cycle):bisect_left(hit_cycles,c["cycle"])] if other != rid]
            if scenario == "scheduling.hit_stream_old_conflict":
                bank, row, _ = decode(request.payload["address"])
                previous = next((x for x in reversed(cas) if x["cycle"] < request.cycle and x["bank"] == bank), None)
                count += bool(previous and previous["row"] != row and len(hits) >= 2)
            else:
                count += len(hits) >= 2 and sum(request.cycle < r["cycle"] < c["cycle"] for r in facts["refs"]) >= 2
        return count
    if scenario in {"scheduling.read_starvation", "scheduling.write_starvation"}:
        samples = [e for e in trace.events if e.payload.get("kind") == "native_fairness"]
        if not samples:
            if not requests: return 0
            raise KeyError("native starvation counters and direction gating")
        read = scenario == "scheduling.read_starvation"
        field, block = ("read_starved", "block_writes") if read else ("write_starved", "block_reads")
        direction = "RD" if read else "WR"
        count = 0
        for e in samples:
            for group in range(4):
                if not (e.payload[field] & (1 << group) and e.payload[block]): continue
                service = next((c for c in cas if c["cycle"] > e.cycle and c["bank"]//4 == group and c["cmd"].startswith(direction)), None)
                if service is not None:
                    request = requests.get(service.get("request_id"))
                    count += bool(request and request.cycle <= e.cycle and
                                  service["request_id"] in data["completed"] and
                                  data["completed"][service["request_id"]]-request.cycle <= trace.metadata["request_deadline_ck"])
        return count
    if scenario == "interface.source_fairness":
        if trace.metadata.get("axi_lifecycle",{}).get("status") != "pass": raise KeyError("AXI lifecycle")
        offers = [e for e in trace.events if e.payload.get("kind") == "source_offer"]
        if not offers:
            if not requests: return 0
            raise KeyError("per-source eligible offers")
        populations = Counter(r.payload["source_id"] for r in requests.values())
        count = 0
        for offer in offers:
            rid = offer.payload["request_id"]; request = requests.get(rid)
            if request is None or rid not in data["completed"]: continue
            source = request.payload["source_id"]
            competitors = [r for r in requests.values() if r.payload["source_id"] != source and
                           populations[r.payload["source_id"]] >= 2*populations[source] and
                           offer.cycle <= r.cycle <= data["completed"][rid]]
            count += len(competitors) >= 2 and data["completed"][rid]-offer.cycle <= trace.metadata["request_deadline_ck"]
        return count
    if scenario in {"maintenance.defer_pullin", "scheduling.priority_command"}:
        samples = [e for e in trace.events if e.payload.get("kind") == "native_refresh_policy"]
        if not samples:
            if not requests: return 0
            raise KeyError("native refresh pending credits and arbitration")
        if any(e.payload["overflow"] or not 0 <= e.payload["pending"] <= 15 for e in samples):
            raise ValueError("refresh credit overflow")
        if scenario == "maintenance.defer_pullin":
            # Normal request-to-REF pipeline latency is not a postponed epoch.
            # Require an actual deferral gate or at least two owed intervals.
            return sum(e.payload["pending"] > 0 and
                       (e.payload["blocked"] or e.payload["pending"] >= 2) and
                       any(e.cycle < r["cycle"] for r in facts["refs"]) for e in samples)
        eligible_refs = [r["cycle"] for r in facts["refs"] if cas and cas[-1]["cycle"] > r["cycle"]]
        queue_cycles = data["queue_cycles"]; queues = data["queues"]
        return sum(bool(e.payload["ref_req"]) and bool(eligible_refs) and e.cycle <= eligible_refs[-1] and
                   bool(queues) and sum(queues[max(0,bisect_right(queue_cycles,e.cycle)-1)].payload.get(f,0)
                                       for f in ("read_len","write_len","active_len")) > 0
                   for e in samples)
    if scenario == "history.auto_precharge_refresh":
        due = [e for e in trace.events if e.payload.get("kind") == "native_refresh_due"]
        timing = trace.metadata["auto_precharge_timing"]; opened = {}; count = 0
        for c in commands:
            if c["cmd"] == "ACT": opened[c["bank"]] = c["cycle"]
            elif c["cmd"] in CAS_COMMANDS and c.get("auto_precharge"):
                recovery = timing["nRTP"] if c["cmd"].startswith("RD") else timing["nCWL"]+timing["nBL"]+timing["nWR"]
                end = max(opened[c["bank"]]+timing["nRAS"], c["cycle"]+recovery)+timing["nRP"]
                count += any(c["cycle"] <= e.cycle < end and
                             any(r["cycle"] >= end and r["rank"] == c["rank"] for r in facts["refs"]) for e in due)
                opened.pop(c["bank"], None)
            elif c["cmd"] == "REF" or core._precharge_all(c): opened.clear()
            elif c["cmd"] == "PRE": opened.pop(c["bank"],None)
        return count
    if scenario == "maintenance.cadence":
        due = [e for e in trace.events if e.payload.get("kind") == "native_refresh_due"]
        if not trace.metadata.get("native_refresh_observed") and not due:
            raise KeyError("native refresh interval monitor")
        if trace.metadata.get("refresh_origin") != "autonomous":
            return 0
        count = 0
        for left, right in zip(due, due[1:]):
            interval = right.payload["interval_ck"]
            refs = [r for r in facts["refs"]
                    if left.cycle <= r["cycle"] < right.cycle and r["rank"] == left.payload["rank"]]
            # The generated 1333 MHz clock is rounded in picoseconds. Count
            # actual UI samples rather than dividing wall time by nominal tCK.
            ticks = (bisect_left(data["queue_cycles"], right.cycle) -
                     bisect_left(data["queue_cycles"], left.cycle))
            count += (4*ticks == interval and len(refs) == 1 and
                      left.payload["pending"] < 15 and right.payload["pending"] < 15)
        return count
    if scenario == "interface.id_wrap":
        if trace.metadata.get("axi_lifecycle", {}).get("status") != "pass":
            raise KeyError("AXI lifecycle checks")
        previous = {}; count = 0
        for request in requests.values():
            p = request.payload
            key = p["source_id"]
            if key in previous:
                older = previous[key]
                sources = len(trace.metadata["axi_lifecycle"]["outstanding_limits"])
                source_bits = max(1, (sources-1).bit_length())
                modulus = 1 << (trace.metadata["controller_config"]["axi_id_width"]-source_bits)
                count += (older.payload["transaction_id"] == modulus-1 and p["transaction_id"] == 0 and
                          older.payload["request_id"] in data["completed"] and
                          data["completed"][older.payload["request_id"]] <= request.cycle)
            previous[key] = request
        return count
    if scenario == "interface.burst_4k":
        if trace.metadata.get("axi_lifecycle", {}).get("status") != "pass":
            raise KeyError("AXI lifecycle checks")
        beat_bytes = trace.metadata.get("controller_config",{}).get("axi_data_width",64)//8
        return sum((p["axi_address"] & 4095) + p["burst_length"]*beat_bytes == 4096 and
                   p["request_id"] in data["completed"] and
                   (p["op"] == "WRITE" or p["request_id"] in checked_ids)
                   for r in requests.values() for p in [r.payload])
    if scenario.startswith("scheduler.") or scenario in {
        "scheduling.bank_arbitration", "scheduling.hit_over_miss",
        "scheduling.ready_over_blocked",
    }:
        if "scheduler" not in trace.metadata.get("streams_native",[]): raise KeyError("native CAS arbitration")
        decisions = [e.payload for e in trace.events if e.kind == "scheduler" and e.payload.get("path") == "native_cas"]
        count = 0
        for d in decisions:
            candidates = d["candidates"]; selected = next(c for c in candidates if c["selected"])
            if scenario == "scheduling.ready_over_blocked":
                count += any(c["blocked_by"] == "tRCD" and
                             c["residence_ck"] > selected["residence_ck"] and
                             c["service_cycle"] > selected["service_cycle"]
                             for c in d["blocked_candidates"])
            elif scenario == "scheduler.multiple_eligible": count += len(candidates)>1
            elif scenario == "scheduler.older_bypassed": count += any(c["residence_ck"]>selected["residence_ck"] for c in candidates)
            elif scenario == "scheduler.aged_selected": count += selected["residence_ck"]>=256
            elif scenario in {"scheduler.hit_competes_miss", "scheduling.hit_over_miss"}:
                count += selected["hit"] and any(not c["hit"] and
                    (scenario != "scheduling.hit_over_miss" or c["residence_ck"]>selected["residence_ck"]) for c in candidates)
            else: count += len({c["bank"] for c in candidates})>1
        return count
    if scenario == "queue.read_write_compete":
        return sum(q.payload["ui_read_reserved"] > 0 and
                   q.payload["ui_write_reserved"] > 0
                   for q in data["queues"])
    if scenario in {"queue.full_release", "queue.full_then_release", "queue.full_during_refresh"}:
        queues = data["queues"]
        if scenario == "queue.full_during_refresh":
            return sum(bool(next((q.payload["group_full"] for q in reversed(queues) if q.cycle<=r["cycle"]),0)) for r in facts["refs"])
        full = {}; count = 0
        for q in queues:
            for group in range(4):
                if q.payload["group_full"] & (1<<group): full.setdefault(group,q.cycle)
                elif group in full:
                    start=full.pop(group)
                    if scenario == "queue.full_then_release": count += 1
                    else:
                        for blocked in trace.events:
                            if blocked.kind!="backpressure" or not start<=blocked.cycle<=q.cycle: continue
                            req=requests.get(blocked.payload["request_id"])
                            if req and decode(req.payload["address"])[0]>>2==group and req.cycle>=q.cycle:
                                count+=1; break
        return count
    if scenario in {"queue.simultaneous_push_pop", "queue.pointer_wrap"}:
        fifo = [e.payload for e in trace.events if e.payload.get("kind")=="native_fifo"]
        if scenario.endswith("simultaneous_push_pop"): return sum(p["occupancy"]>0 and p["push"] and p["pop"] for p in fifo)
        return sum((p["push"] and p["wptr"]==3) or (p["pop"] and p["rptr"]==3) for p in fifo)
    if scenario == "mapping.all_banks":
        return int(set(range(geometry["bank_groups"]*geometry["banks_per_group"])) <= {c["bank"] for c in cas})
    if scenario == "mapping.all_bg":
        groups = [c["bank"]//geometry["banks_per_group"] for c in cas]
        return int(set(range(geometry["bank_groups"])) <= set(groups) and any(a != b for a,b in zip(groups,groups[1:])))
    if scenario == "mapping.row_boundary":
        rows = {c["row"] for c in verified}
        return int({0, geometry["rows"]-1} <= rows and any(r & (1 << (geometry["rows"].bit_length()-2)) for r in rows))
    if scenario == "mapping.column_boundary":
        end = 8*(geometry["columns"]-1)
        return sum(a["col"] == end and b["col"] == 0 and
                   a["bank"] == b["bank"] and b["row"] == a["row"]+1
                   and a.get("request_id") in checked_ids and b.get("request_id") in checked_ids
                   for a,b in zip(verified,verified[1:]))
    if scenario == "mapping.address_alias":
        values = {}
        full_mask = (1 << (trace.metadata.get("controller_config",{}).get("axi_data_width",64)//8))-1
        for e in checked:
            for dep in e.payload.get("write_dependencies", ()):
                writer = requests.get(dep["request_id"])
                if writer and writer.payload.get("byte_enable",full_mask) == full_mask:
                    payload = writer.payload
                    beat = dep.get("beat_index",0)
                    value = (payload["beat_data"][beat] if payload.get("beat_data") else
                             payload.get("write_data",payload.get("expected_write_data")))
                    values[requests[e.payload["request_id"]].payload["address"]] = value
        # Active address bits are declared by the backend's logical mapping.
        bits = trace.metadata.get("logical_address_bits", range(26))
        return int(all(any((a ^ b) == 1 << bit and va is not None and vb is not None and va != vb
                          for a,va in values.items() for b,vb in values.items()) for bit in bits))
    if scenario in {"row_policy.precharge_all", "maintenance.all_banks_close"}:
        opened = set(); closed_many = False; count = 0
        for c in commands:
            key = (c["rank"],c["bank"])
            if c["cmd"] == "ACT": opened.add(key)
            elif c["cmd"] in {"PRE", "PREA"}:
                if core._precharge_all(c):
                    closed_many |= len([x for x in opened if x[0] == c["rank"]]) >= 2
                    opened = {x for x in opened if x[0] != c["rank"]}
                else: opened.discard(key)
            elif c["cmd"] == "REF":
                count += scenario == "maintenance.all_banks_close" and not any(x[0] == c["rank"] for x in opened)
            elif c["cmd"] in CAS_COMMANDS:
                if scenario == "row_policy.precharge_all" and closed_many: count += 1; closed_many = False
                if c.get("auto_precharge"): opened.discard(key)
        return count
    if scenario == "initialization.before_ready":
        ready_time = trace.metadata["initialization_ready_time_ps"]
        return sum(e.payload["t"] < ready_time and e.payload.get("ready") == 0 and
                   e.payload["request_id"] in requests and
                   e.payload["app_addr"] == requests[e.payload["request_id"]].payload["app_addr"] and
                   (e.payload["app_cmd"] == 1) == (requests[e.payload["request_id"]].payload["op"] == "READ") and
                   any(c.get("request_id") == e.payload["request_id"] for c in cas)
                   for e in trace.events
                   if e.payload.get("kind") == "initialization_offer")
    if scenario == "initialization.ready_first_access":
        if not trace.metadata.get("initialization_observed"): raise KeyError("initialization-ready monitor")
        first = [next((r for r in requests.values() if r.payload["op"] == op), None) for op in ("READ","WRITE")]
        return int(all(r and r.payload["request_id"] in data["completed"] and
                       any(c.get("request_id") == r.payload["request_id"] for c in cas) for r in first) and
                   first[0].payload["request_id"] in checked_ids)
    if scenario in {"flow.request_stability", "flow.wdf_stability"}:
        if trace.metadata.get("native_stability",{}).get("status") != "pass": raise KeyError("native pin stability checks")
        channel = "CMD" if scenario.endswith("request_stability") else "WDF"
        return sum(e.payload.get("kind") == "native_stall" and e.payload["channel"] == channel for e in trace.events)
    if scenario == "flow.saturation_drain":
        return int(any(e.kind == "backpressure" for e in trace.events) and
                   any(e.payload.get("kind") == "workload_drained" for e in trace.events) and
                   set(requests) <= set(data["completed"]))
    if scenario == "maintenance.idle_refresh":
        queues = data["queues"]
        return sum(not _pending_at(trace,r["cycle"]) and
                   not any(e.kind in CAS_COMMANDS and e.cycle == r["cycle"] for e in trace.events) and
                   (not queues or not any(next((q.payload for q in reversed(queues) if q.cycle <= r["cycle"]),{}).get(f,0) for f in ("read_len","write_len","active_len")))
                   for r in facts["refs"])
    if scenario == "history.mask_refresh_raw":
        count = 0
        full_mask = (1 << (trace.metadata.get("controller_config",{}).get("axi_data_width",64)//8))-1
        for read in checked:
            req = requests[read.payload["request_id"]]
            for dep in read.payload.get("write_dependencies", ()):
                count += 0 < dep["byte_enable"] < full_mask and any(
                    c.get("request_id") == dep["request_id"] and c["cmd"].startswith("WR") and
                    any(max(c["cycle"],dep["cycle"]) < r["cycle"] < req.cycle and r["rank"] == c["rank"] for r in facts["refs"]) for c in cas)
        return count
    if scenario == "history.repeated_recovery":
        # Two refresh-separated reopen episodes, each containing hit/conflict.
        episodes = 0; previous = 0
        for ref in facts["refs"]:
            segment = [c for c in commands if previous <= c["cycle"] < ref["cycle"]]
            if segment:
                services = _facts(segment)["services"]
                episodes += any("hit" in s and "conflict" in s for s in services.values())
            if episodes >= 2:
                return int(any(c["cmd"] == "ACT" and c["cycle"] > ref["cycle"] for c in commands))
            previous = ref["cycle"]
        return 0
    if scenario == "reliability.deadline":
        deadline = trace.metadata["request_deadline_ck"]
        return int(bool(requests) and all(rid in data["completed"] and 0 <= data["completed"][rid]-r.cycle <= deadline for rid,r in requests.items()))
    if scenario == "row_policy.policy_close_idle":
        queues = data["queues"]
        return sum(c.get("opened_row") is not None and
                   all(row == c["opened_row"] for row in c.get("pending_rows", ())) and
                   not c.get("a10") and
                   not next((q.payload.get("refresh_pending",0) for q in reversed(queues) if q.cycle<=c["cycle"]),0)
                   for c in commands if c["cmd"]=="PRE")
    if scenario == "maintenance.due_under_load":
        queues = data["queues"]
        return sum(q.payload.get("refresh_pending") and (i==0 or not queues[i-1].payload.get("refresh_pending")) and
                   len({decode(r.payload["address"])[0] for r in _pending_at(trace,q.cycle)})>=2 for i,q in enumerate(queues))
    if scenario == "history.queue_full_refresh":
        return sum(q.payload.get("group_full",0)>0 and q.payload.get("refresh_pending",0)>0 for q in data["queues"])
    if scenario == "history.backpressure_turnaround":
        return sum(any(b.cycle<=a["cycle"]<c["cycle"]<=requests[b.payload["request_id"]].cycle and
                       a["cmd"]!=c["cmd"] for a,c in zip(cas,cas[1:])) for b in trace.events
                   if b.kind=="backpressure" and b.payload["request_id"] in requests)
    if scenario == "history.multi_source_conflict":
        if "scheduler" not in trace.metadata.get("streams_native", []):
            raise KeyError("native CAS arbitration")
        count = 0
        for decision in trace.events:
            if decision.kind != "scheduler" or decision.payload.get("path") != "native_cas":
                continue
            pending = _pending_at(trace, decision.cycle)
            ready_banks = {c["bank"] for c in decision.payload["candidates"]}
            for request in pending:
                bank, row, _ = decode(request.payload["address"])
                count += any(other != bank for other in ready_banks) and any(
                    p.payload["source_id"] != request.payload["source_id"] and
                    decode(p.payload["address"])[0] == bank and
                    decode(p.payload["address"])[1] != row for p in pending)
        return count
    if scenario in {"interface.burst_lengths", "interface.id_wrap", "data.reordered_response"}:
        if trace.metadata.get("axi_lifecycle",{}).get("status")!="pass":raise KeyError("AXI lifecycle")
        if scenario == "interface.burst_lengths":
            return int({1,4,8} <= {r.payload["burst_length"] for r in requests.values()})
        if scenario == "data.reordered_response":
            return core.predicate(trace,{"type":"axi_observation","scenario":"interface.different_id_reorder"})
        by_source=defaultdict(list)
        for r in requests.values():by_source[r.payload["source_id"]].append(r.payload["axi_id"])
        return sum(b<a for ids in by_source.values() for a,b in zip(ids,ids[1:]))
    raise ValueError("unknown native scenario: " + scenario)


def _mig(trace, scenario):
    requests=_requests(trace)
    if "reset" in scenario:
        recovery=[e for e in trace.events if e.payload.get("kind")=="reset_recovered"]
        if trace.metadata.get("reset_policy")=="none" and not recovery:return 0
        if trace.metadata.get("reset_policy") not in {"drain_then_reset","cancel_on_reset"}: raise KeyError("reset configuration")
        if not recovery: return 0
        if scenario=="read_write_after_reset":
            count=0
            assertions=[e.cycle for e in trace.events if e.payload.get("kind")=="reset_asserted"]
            for r in recovery:
                end=min((c for c in assertions if c>r.cycle),default=trace.payload_cycles+1)
                post_ids={e.payload["request_id"] for e in requests.values() if r.cycle<e.cycle<end}
                served={"READ" if e.kind in {"RD","RDA"} else "WRITE" for e in trace.events
                    if e.kind in {"RD","RDA","WR","WRA"} and r.cycle<e.cycle<end
                    and e.payload.get("request_id") in post_ids}
                count+=int({"READ","WRITE"}.issubset(served))
            return count
        count=0
        for read in trace.events:
            if read.kind!="completed" or read.payload.get("checked")!=1 or read.payload.get("match")!=1 or read.cycle<=recovery[0].cycle: continue
            req=requests[read.payload["request_id"]]
            reset_cycle=max(r.cycle for r in recovery if r.cycle<read.cycle)
            if "write_dependencies" not in read.payload:
                raise KeyError("checked read byte-scoreboard write provenance")
            count += any(reset_cycle < dep["cycle"] < req.cycle and
                         0 < dep["byte_enable"] < (1 << (trace.metadata.get("controller_config",{}).get("axi_data_width",64)//8))-1 and
                         dep["request_id"] in requests and
                         requests[dep["request_id"]].payload["address"] == req.payload["address"]
                         for dep in read.payload["write_dependencies"])
        return count
    core._stream(trace,"command")
    direction="RD" if scenario=="zq_read_recovery" else "WR"
    return sum(any(c.kind.startswith(direction) and c.cycle>z.cycle for c in trace.events) for z in trace.events if z.kind=="ZQC")


def evaluate(trace, model, evidence_directory=None, include_base=True):
    token=_evaluation_cache.set({})
    try:
        return _evaluate(trace,model,evidence_directory,include_base)
    finally:
        _evaluation_cache.reset(token)


def _evaluate(trace, model, evidence_directory=None, include_base=True):
    # Existing correctness checks remain exactly scope-v1 semantics.
    base={**model,"items":[i for i in model["items"] if not i["predicate"] or not i["predicate"]["type"].startswith("interaction_")]}
    report=(core.evaluate(trace,base,trace.metadata.get("timing_profile")) if include_base else {
        "backend": trace.backend_id, "bins": [], "missing_evidence_ids": [],
        "evaluation_status": "complete", "integrity": {"status": "not_checked"},
        "timing": {"status": "not_checked"}})
    scheduler=None
    if evidence_directory is not None and trace.backend_id=="opendram":
        from .opendram_diagnostics import scheduler_report
        scheduler=scheduler_report(Path(evidence_directory))
    for item in model["items"]:
        if not item["predicate"] or not item["predicate"]["type"].startswith("interaction_"): continue
        row={"id":item["id"],"family":item["family"],"level":item["level"],"status":"scope_gap","count":0}
        if item["platforms"][trace.backend_id]["status"]=="implemented":
            try:
                if item["predicate"]["type"]=="interaction_od_scheduler": count=_scheduler(scheduler,item["predicate"]["scenario"])
                else:
                    # Never carry command/queue histories across reset epochs.
                    boundaries=[i for i,e in enumerate(trace.events) if e.payload.get("kind")=="reset_asserted"]
                    if boundaries and item["id"] not in {"initialization.reset_outstanding","initialization.reset_maintenance"} and item["predicate"]["type"] not in {"interaction_mig_interaction","interaction_axi_interaction"}:
                        count=sum(predicate(replace(trace,events=trace.events[a:b]),item["predicate"]) for a,b in zip([0]+boundaries,boundaries+[len(trace.events)]))
                    else: count=predicate(trace,item["predicate"])
                row.update(count=count,status="hit" if count else "miss")
            except KeyError as exc: row.update(status="no_evidence",reason=str(exc))
            except (ValueError,TypeError) as exc: row.update(status="invalid",reason=str(exc))
        report["bins"].append(row)
    ids=[i["id"] for i in model["items"] if i["platforms"][trace.backend_id]["status"]=="implemented"]
    report["denominator"]={"count":len(ids),"ids":ids,"policy":"predeclared configuration; never filtered by reachability or methods"}
    report["missing_evidence_ids"]=list(dict.fromkeys(report["missing_evidence_ids"]+[r["id"] for r in report["bins"] if r["status"] in {"no_evidence","invalid"}]))
    report["evaluation_status"]="incomplete" if report["missing_evidence_ids"] else "complete"
    report["model_version"]=model["schema_version"]
    from .search.protocol import digest
    report["model_digest"]=digest(model)
    report["by_family"]={family:{"denominator":sum(r["id"] in ids and r["family"]==family for r in report["bins"]),
        "hit":sum(r["status"]=="hit" and r["family"]==family for r in report["bins"])} for family in sorted({i["family"] for i in model["items"]})}
    return report


def _scheduler(report,scenario):
    if report is None or report["evaluation_status"]!="complete" or report["request_scheduler"]["evaluation_status"]!="complete":
        raise KeyError("validated enqueue/ready-set/age/selection-to-bus evidence")
    if scenario=="competing_banks": return report["competing_cas_decisions"]
    count=0
    for decision in report["request_scheduler"]["decisions"]:
        candidates=decision["candidates"]; selected=next(c for c in candidates if c["selected"])
        if scenario=="multiple_eligible": count+=decision["candidate_count"]>1
        elif scenario=="hit_competes_miss": count+=bool(selected["hit"] and any(not c["hit"] for c in candidates))
        elif scenario=="older_bypassed": count+=any(c["residence_ck"]>selected["residence_ck"] for c in candidates)
        elif scenario=="aged_selected": count+=selected["residence_ck"]>=256
    return count


def build():
    """Return the current frozen catalogue; definitions are maintained in benchmark/."""
    return json.loads((ROOT / "benchmark/catalogue.json").read_text())


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("action",choices=("build","evaluate"));parser.add_argument("--evidence",type=Path);parser.add_argument("--out",type=Path)
    args=parser.parse_args()
    if args.action=="build":result=build()
    else:
        from .platform_matrix import _load_trace
        from .search.protocol import write
        if args.evidence is None or args.out is None:raise ValueError("evaluate requires original evidence and a separate output path")
        config=json.loads((args.evidence/"config.json").read_text());meta=json.loads((args.evidence/"metadata.json").read_text())
        platform=meta.get("timing_profile",{}).get("platform") or ("ramulator2" if "real_cpp" in meta.get("execution","") else None)
        if platform is None:raise ValueError("platform must be resolved from evidence timing profile")
        trace=_load_trace(args.evidence,platform);result=evaluate(trace,configured_model(platform,config),args.evidence);write(args.out,result)
    print(json.dumps(result))


if __name__=="__main__":main()

