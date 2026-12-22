"""Scope-driven, platform-local coverage. Historical curated registries stay intact.

The catalogue includes unimplemented requirements. Only explicitly mapped bins
are evaluated; missing evidence is never a miss. No admission rule uses hit rate,
method ranking, control discrimination, or correlation.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from collections import deque
import hashlib
import json
from pathlib import Path
import subprocess
import time

from .contracts import PlatformTrace, TraceEvent
from .points import CAS_COMMANDS, _command_events, _facts, _predicate, integrity_report, timing_report

ROOT = Path(__file__).resolve().parents[2]
PLATFORMS = ("ramulator2", "opendram", "vivado_xsim_mig")
SOURCES = {
    "ramulator": {"url": "https://github.com/CMU-SAFARI/ramulator2", "revision": "c6c7a5de0cef35935d6fad7369e6271406798865", "anchors": ["README.md#5-validation-and-regression-tests", "tests/device_timings", "tests/controller_scheduling"]},
    "litedram": {"url": "https://github.com/enjoy-digital/litedram", "revision": "01443bd19ecb74d72bd45f9a4cc81371903e36f6", "anchors": ["test/test_bankmachine.py", "test/test_multiplexer.py", "test/test_crossbar.py"]},
    "opendram": {"url": "https://github.com/FanosResearch/OpenDRAM", "revision": "604a02782092571bab813f13ff91fab0597f7cd5", "local_original_revision": "6894f1e59145d89dd7664ce6896a3565d2f752dc", "anchors": ["README.md", "benchmarks/synthetic_x16/description.txt", "src/axi_vip/axi_vip_0_mst_stimulus.svh"]},
    "dramsys": {"url": "https://github.com/tukl-msd/DRAMSys", "revision": "c6406c5c8b0580f7db1eb9e0ca90708b72298c28", "anchors": ["README.md#included-features", "README.md#trace-analyzer-consulting-and-custom-tailored-modifications"]},
    "formal": {"url": "https://doi.org/10.1145/3565053.3565059", "anchors": ["bibliographic record; protocol/state/timing framework, not a per-bin DDR4 specification"]},
    "mig": {"url": "https://docs.amd.com/r/en-US/pg150-ultrascale-memory-ip/DDR4-SDRAM", "anchors": ["PG150 portal located; detailed optional-feature enablement requires generated-IP configuration", "native/mig_driver.sv"]},
}


def catalogue():
    items = []

    def add(pid, family, behavior, predicate=None, platforms=PLATFORMS, source="ramulator",
            check="command legality and lifecycle", observation="complete mapped command bus",
            level="basic", applicability="DDR4; enabled feature and configured geometry"):
        items.append({"id": pid, "family": family, "behavior": behavior, "level": level,
                      "trigger": behavior, "observation": observation, "correctness": check,
                      "source_ids": source.split(","), "applicability": applicability,
                      "predicate": predicate,
                      "platforms": {p: {"status": "implemented" if predicate and p in platforms else "execution_or_observation_gap",
                                         "reason": "explicit trace predicate; campaign evidence reported separately" if predicate and p in platforms
                                         else "needs feature configuration, driver or independent monitor; retained in scope"}
                                    for p in PLATFORMS}})

    for cmd in ("ACT", "RD", "WR", "PRE", "PREA", "REF", "RDA", "WRA"):
        add("command." + cmd.lower(), "row_state", "Observe actual " + cmd + " command", {"type": "command", "cmd": cmd})
    for name, pred, behavior in (
        ("first_read", "first_read", "Closed bank activated then first RD on that open row"),
        ("first_write", "first_write", "Closed bank activated then first WR on that open row"),
        ("row_hit", "row_hit", "Subsequent CAS serves already serviced open row"),
        ("conflict_recovery", "row_conflict_recovery", "Pending different-row demand induces PRE, ACT and service in same bank"),
        ("bank_state_overlap", "bank_overlap", "Two serviced bank open epochs overlap, not concurrent data transfers")):
        add("state." + name, "row_state", behavior, {"type": pred})
    for labels in (("hit", "hit"), ("conflict", "hit"), ("hit", "conflict", "hit"),
                   ("conflict", "hit", "conflict"), ("conflict", "conflict", "conflict"),
                   ("hit", "hit", "conflict", "hit")):
        add("state." + "_".join(labels), "history", "Same-bank consecutive served epochs: " + " -> ".join(labels),
            {"type": "bank_service_sequence", "values": list(labels)}, level="interaction")
    for direction in ("RD", "WR"):
        for scope in ("same_bank", "same_bg", "diff_bg"):
            add(f"service.{direction.lower()}_{scope}", "scheduling", "Adjacent actual " + direction + " services in " + scope,
                {"type": "cas_pair", "first": direction, "second": direction, "scope": scope})
    for first, second in (("RD", "WR"), ("WR", "RD")):
        for scope in ("same_bank", "same_bg", "diff_bg"):
            add(f"turnaround.{first.lower()}_{second.lower()}_{scope}", "turnaround", f"Adjacent actual {first} then {second} in {scope}",
                {"type": "cas_pair", "first": first, "second": second, "scope": scope})
    # Timing applicability and actual checked opportunities are independent from
    # whether a scheduler ever reaches the exact lower bound.
    rules = [("nRCD", "ACT", "CAS", "bank", 1), ("nRP", "PRE", "ACT", "bank", 1),
             ("nRAS", "ACT", "PRE", "bank", 1), ("nRC", "ACT", "ACT", "bank", 1),
             ("nRRDS", "ACT", "ACT", "diff_bg", 1), ("nRRDL", "ACT", "ACT", "same_bg", 1),
             ("nFAW", "ACT", "ACT", "rank", 4), ("nCCDS", "RD", "RD", "diff_bg", 1),
             ("nCCDL", "RD", "RD", "same_bg", 1), ("nCCDS", "WR", "WR", "diff_bg", 1),
             ("nCCDL", "WR", "WR", "same_bg", 1), ("nRTP", "RD", "PRE", "bank", 1),
             ("nCWL+nBL+nWR", "WR", "PRE", "bank", 1),
             ("nCWL+nBL+nWTRS", "WR", "RD", "diff_bg", 1),
             ("nCWL+nBL+nWTRL", "WR", "RD", "same_bg", 1),
             ("nRFC", "REF", "ACT", "rank", 1)]
    for param, a, b, scope, window in rules:
        for boundary in (False, True):
            suffix = "boundary" if boundary else "exercised"
            pid = f"timing.{param.replace('+', '_').lower()}_{a.lower()}_{suffix}"
            add(pid, "timing", f"{a}->{b}, {scope}, {param}, " + ("exact nominal boundary" if boundary else "constraint checking opportunity"),
                {"type": "timing_pair", "first": a, "second": b, "scope": scope,
                 "parameters": param.split("+"), "window": window, "boundary": boundary},
                check="independent timing lower-bound assertion; violations never count as legal opportunities")
    for field in ("read_len", "write_len", "active_len", "priority_len"):
        for depth in (1, 4, 8):
            add(f"queue.{field}_{depth}", "queue", f"Native {field} reaches at least {depth}",
                {"type": "queue_depth", "field": field, "minimum": depth}, ("ramulator2",),
                observation="native queue snapshots including configured capacities")
    for mode in (False, True):
        add("queue.enter_" + ("write_drain" if mode else "read_mode"), "queue", "Observed write_mode transition to " + str(mode),
            {"type": "queue_mode", "value": mode}, ("ramulator2",), observation="native write_mode transition, not traffic direction")
    for result in ("forwarded", "coalesced"):
        add("queue." + result, "queue", "Native enqueue actually reports " + result,
            {"type": "native_enqueue", "result": result}, ("ramulator2",), check="completion and dependency correctness; simulator does not model data values",
            observation="native enqueue result; no discrimination admission gate")
    add("flow.request_blocked", "flow", "Actual submission rejected or UI command stalled", {"type": "event", "kind": "backpressure"},
        ("ramulator2", "vivado_xsim_mig"), observation="native send rejection or UI !ready")
    add("flow.accept_after_block", "flow", "Same request accepted after native/UI backpressure", {"type": "backpressure_recovery"},
        ("ramulator2", "vivado_xsim_mig"), observation="request ID correlated rejection and acceptance", level="transition")
    add("maintenance.refresh_traffic", "maintenance", "Same-rank actual CAS before and after REF within 2048 CK",
        {"type": "refresh_with_traffic", "window_cycles": 2048}, level="interaction")
    add("maintenance.repeated_refresh", "maintenance", "Two actual autonomous REF periods in observation window",
        {"type": "refresh_count", "minimum": 2}, level="sequence")
    for direction in ("RD", "WR"):
        add("maintenance.resume_" + direction.lower(), "maintenance", "First post-REF CAS in same rank is " + direction,
            {"type": "refresh_resume", "direction": direction}, level="transition")
    add("maintenance.pending_drain_overlap", "history", "Native refresh arbitration overlaps pending traffic while write drain is active",
        {"type": "refresh_write_drain"}, ("ramulator2",), level="interaction", observation="same-epoch queue mode and native refresh overlap event")
    od_keys = {
        "request_queue_full": "od:req:queue:full", "command_queue_full": "od:cmd:queue:full",
        "command_queue_bundle": "od:cmd:queue:multi:command:bundle", "command_queue_dequeue": "od:cmd:queue:dequeue",
        "blocked_command_generator": "od:req:scheduler:blocked:by:command:generator",
        "blocked_refresh": "od:req:scheduler:blocked:by:refresh",
        "select_open_row": "od:req:scheduler:open:row:selected", "select_conflict": "od:req:scheduler:close:request:selected",
        "page_idle_active": "od:page:table:idle:to:active", "page_active_idle": "od:page:table:active:to:idle",
        "page_refresh_close": "od:page:table:refresh:closes:banks", "multi_slot_issue": "od:cmd:scheduler:multi:slot:issue",
        "cas_slot0": "od:cmd:scheduler:cas:slot0", "cas_slot2": "od:cmd:scheduler:cas:slot2",
        "refresh_ack": "od:refresh:ack:seen", "zq_ack": "od:zq:ack:seen"}
    for name, key in od_keys.items():
        add("opendram." + name, "rtl_internal", "RTL observation site: " + key,
            {"type": "fcov_key_at_least", "key": key}, ("opendram",), "opendram",
            observation="local FCOV hook at named RTL site; not official vendor coverage; decision bins do not assert bus service",
            check="independent command bus and request lifecycle; hook means only its named internal event")
    add("assertion.lifecycle_trigger", "reliability", "Accepted requests exercise independent completion/duplicate/loss/deadline checks",
        {"type": "lifecycle_opportunity"}, observation="native accepted IDs, expected manifest and independently captured completion stream",
        check="lifecycle oracle verdict separate from trigger coverage")
    add("mig.read_scoreboard_trigger", "data", "Actual read response is compared against independent expected write data",
        {"type": "data_check_opportunity"}, ("vivado_xsim_mig",), "mig", observation="independent expected data and native read response",
        check="a mismatch still exercises the check; scoreboard failure is reported separately")

    # Requirements retained even where the current request-only harness cannot
    # execute or observe them. Each line is a concrete scenario, not an invented hit.
    pending = {
        "initialization": ("mig,opendram", "reset/calibration status + interface handshake + post-reset scoreboard", [
            ("before_ready", "Requests presented before initialization completes must obey interface acceptance contract"),
            ("ready_first_access", "First read and write after initialization complete"),
            ("reset_idle", "Reset idle controller then access previously used bank"),
            ("reset_outstanding", "Reset with pending reads and writes; classify aborted versus retained requests"),
            ("reset_maintenance", "Reset during maintenance then reinitialize and resume"),
            ("calibration_recovery", "Calibration completion or failure followed by allowed traffic")]),
        "mapping": ("litedram,dramsys,opendram", "native accepted coordinates + mapper round trip + data alias scoreboard", [
            ("all_banks", "Service each configured bank, not merely generate bank labels"),
            ("all_bg", "Service each bank group and switch between groups"),
            ("all_ranks", "Service each configured rank and rank-switch timing"),
            ("all_channels", "Independent channel service and channel arbitration"),
            ("column_boundary", "Last legal burst column and next row access"),
            ("row_boundary", "First/last legal rows and high row-address bits"),
            ("address_alias", "Write distinct patterns to addresses differing in each mapped bit and check no alias"),
            ("invalid_address", "Out-of-range or unsupported burst address receives specified rejection")]),
        "row_policy": ("litedram,ramulator", "command bus with explicit auto-precharge semantics and page state", [
            ("read_auto_precharge", "RDA closes row then next same-bank access reactivates"),
            ("write_auto_precharge", "WRA write recovery then same-bank reactivation"),
            ("policy_close_idle", "Page-policy closure occurs without pending conflict"),
            ("precharge_all", "PREA closes multiple active banks before subsequent service")]),
        "scheduling": ("ramulator,litedram,opendram", "ready set + selected request ID + age + bus service", [
            ("ready_over_blocked", "Ready request competes with older timing-blocked request"),
            ("hit_over_miss", "Ready row hit competes with older row miss"),
            ("oldest_tiebreak", "Equal-readiness requests compete and age tie-break is exercised"),
            ("hit_stream_old_conflict", "Sustained row-hit stream competes with old conflicting request"),
            ("read_starvation", "Write-heavy load must eventually serve waiting read under stated fairness bound"),
            ("write_starvation", "Read-heavy load must eventually serve waiting write under stated fairness bound"),
            ("priority_command", "Priority/internal command competes with normal traffic"),
            ("bank_arbitration", "Simultaneously ready banks compete for actual command slots")]),
        "queue": ("ramulator,opendram", "occupancy, capacity, enqueue/dequeue IDs and write-mode boundaries", [
            ("full_release", "Full queue blocks submission then releases a slot and accepts retried request"),
            ("simultaneous_push_pop", "Same cycle native enqueue and dequeue at nonempty queue"),
            ("pointer_wrap", "Enough accepted/dequeued transactions to wrap physical queue pointer"),
            ("write_high_low", "Write occupancy crosses high then low watermark with actual mode transitions"),
            ("read_write_compete", "Read and write buffers simultaneously contain waiting requests"),
            ("forward_partial", "Partial write then overlapping read exercises implemented forwarding semantics"),
            ("coalesce_masks", "Repeated writes with differing masks exercise implemented coalescing")]),
        "data": ("mig,litedram", "accepted address/data/strobes + matched responses + independent memory scoreboard", [
            ("raw", "Write then read same address with causal completion ordering"),
            ("war", "Read then overwrite same address; earlier read returns proper version"),
            ("waw", "Successive distinct-pattern writes then read latest committed version"),
            ("interleaved", "Interleave independent addresses and verify no data cross-contamination"),
            ("byte_mask", "Each enabled byte-mask pattern preserves masked bytes"),
            ("partial_overlap", "Overlapping partial writes merge correctly"),
            ("burst_last_beat", "Final beat and burst boundary data/last signaling"),
            ("reordered_response", "Out-of-order permitted responses matched by full transaction identity")]),
        "flow": ("litedram,mig,opendram", "VALID/READY/data stability + correlated accepted/completed IDs", [
            ("response_stall", "Response held under sink backpressure without data/ID changes"),
            ("response_resume", "Long response stall released and all responses drained once"),
            ("request_stability", "Request command/address stable during ready deassertion"),
            ("wdf_stability", "Write data/mask/end stable while write-data ready is low"),
            ("independent_aw_w", "Address and write-data channels arrive in either order with independent stalls"),
            ("saturation_drain", "Saturate request path then stop injection and completely drain")]),
        "maintenance": ("ramulator,dramsys,litedram,opendram", "refresh request/due/grant/ack + queue state + actual PRE/REF/resume", [
            ("idle_refresh", "Refresh occurs with no pending traffic at native request and command boundaries"),
            ("all_banks_close", "Refresh grant waits for all relevant banks to close"),
            ("due_under_load", "Refresh becomes due while multiple banks have queued requests"),
            ("defer_pullin", "Configured postponed or pulled-in refresh obeys allowed credits and limits"),
            ("cadence", "Multiple refresh intervals and allowable scheduling delay"),
            ("manual_refresh", "Explicit maintenance request handshake followed by legal refresh and recovery"),
            ("zq_traffic", "Configured ZQ maintenance competes with traffic then recovers"),
            ("temperature_mode", "Supported refresh-rate change updates cadence without request loss")]),
        "power": ("dramsys,mig", "enabled power-state entry/exit + command timing + restored service", [
            ("active_down", "Enter active power-down with valid open-bank state"),
            ("precharge_down", "Enter precharge power-down with all banks closed"),
            ("power_exit", "Exit power-down and obey recovery timing before service"),
            ("self_refresh", "Enter and exit self-refresh then check restored traffic/data"),
            ("pending_exit", "New request wakes sleeping controller and completes")]),
        "interface": ("opendram,litedram,mig", "multi-source IDs, accepted beats, burst metadata and ordered responses", [
            ("multi_source", "At least two independent sources simultaneously outstanding"),
            ("same_id_order", "Multiple outstanding transactions with same ID retain required order"),
            ("different_id_reorder", "Different IDs complete in permitted reordered order"),
            ("id_wrap", "Transaction ID counter wraps without aliasing live transactions"),
            ("burst_lengths", "Each supported burst length with correct beat and response counts"),
            ("burst_4k", "AXI 4KB boundary handling for supported legal and rejected forms"),
            ("width_cdc", "Supported width/clock-domain conversion preserves order and data"),
            ("source_fairness", "Hot and sparse sources contend without violating specified fairness")]),
        "reliability": ("mig", "enabled error status/ECC syndrome + injected fault + data/error scoreboard", [
            ("ecc_correct", "Enabled ECC corrects single-bit fault and reports status"),
            ("ecc_uncorrectable", "Enabled ECC reports uncorrectable multi-bit fault"),
            ("error_response", "Protocol-valid error response has matching ID and no silent data acceptance"),
            ("deadline", "All accepted requests resolve or report defined error by explicit deadline"),
            ("duplicate_lost", "Detect intentionally lost or duplicated request/response"),
            ("error_recovery", "After reported fault, supported recovery resumes legal traffic")]),
        "history": ("ramulator,opendram,litedram,mig", "correlated queue/bank/maintenance/source history + command/lifecycle/data oracles", [
            ("refresh_drain_conflict", "Refresh due during write drain while different-row reads wait; inspect service order and eventual recovery"),
            ("backpressure_turnaround", "Request backpressure spans read/write mode change then recovers"),
            ("queue_full_refresh", "Full queue and refresh arbitration overlap before full drain"),
            ("multi_source_conflict", "Different sources conflict on one bank while other banks remain ready"),
            ("mask_refresh_raw", "Masked write, refresh, and dependent read preserve correct data"),
            ("auto_precharge_refresh", "Auto-precharge recovery competes with due refresh"),
            ("old_request_maintenance", "Aged request survives multiple maintenance epochs under competing hit traffic"),
            ("repeated_recovery", "Multiple conflict-hit-maintenance-reopen epochs in one continuous run")]),
    }
    for family, (source, observation, scenarios) in pending.items():
        for name, behavior in scenarios:
            add(f"{family}.{name}", family, behavior, source=source, observation=observation,
                check="feature-specific protocol/timing, request integrity and data assertions when supported",
                level="interaction" if family == "history" else "scenario",
                applicability="configuration-dependent; unsupported and not-exposed features retained with gap status")
    for item in items:
        if item["id"] in {"maintenance.manual_refresh", "maintenance.zq_traffic"}:
            item["predicate"] = {"type": "manual_maintenance", "maintenance": 1 if item["id"] == "maintenance.manual_refresh" else 2}
            item["platforms"]["vivado_xsim_mig"].update(status="configuration_gap", reason="requires explicit user-managed tREFI=0 configuration, tied-off native maintenance ports exposed by isolated testbench wrapper")
        if item["id"] in {"row_policy.read_auto_precharge", "row_policy.write_auto_precharge"}:
            item["predicate"] = {"type": "auto_precharge_recovery", "direction": "RDA" if "read_" in item["id"] else "WRA"}
            for mapping in item["platforms"].values():
                mapping.update(status="implemented", reason="same-bank AP recovery to ACT/REF: max(tRAS, read/write recovery)+tRP; not an implicit immediate PRE")
        if item["id"] in {"interface.multi_source", "interface.same_id_order", "interface.different_id_reorder", "flow.request_stability", "flow.wdf_stability", "flow.response_stall", "flow.response_resume"}:
            item["predicate"] = {"type": "axi_observation", "scenario": item["id"]}
            item["platforms"]["opendram"].update(status="implemented", reason="independent AW/W/B/AR/R pin monitor and per-transaction FIFO/full-ID matcher; no VIP-send inference")
        if item["id"] in {"data.raw", "data.war", "data.waw", "data.interleaved", "data.byte_mask", "data.partial_overlap", "data.burst_last_beat", "flow.independent_aw_w"}:
            item["predicate"] = {"type": "axi_data", "scenario": item["id"].split(".")[1]}
            item["platforms"]["opendram"].update(status="implemented", reason="independent observed WSTRB/W data, byte memory and R-data scoreboard; uninitialized/unordered reads explicitly unchecked")
            if item["id"].startswith("data."):
                item["platforms"]["vivado_xsim_mig"].update(status="implemented", reason="observed native command+WDF+read return, independent Python byte memory; 64-bit UI/DDR BL8 and no response READY")
    for item in items:
        for platform, mapping in item["platforms"].items():
            if mapping["status"] == "implemented":
                continue
            pid = item["id"]
            if pid.startswith("data.") and platform == "ramulator2":
                mapping.update(status="not_modeled", reason="current transaction/timing simulator has no byte data memory model")
            elif pid.startswith("interface."):
                mapping.update(status="driver_gap", reason="current adapter has one source and fixed burst format; extend source/ID/outstanding/beat controls")
            elif pid.startswith("initialization.") and platform == "ramulator2":
                mapping.update(status="not_modeled", reason="native model starts initialized; PHY calibration and electrical startup not modeled")
            elif pid in {"mapping.all_ranks", "mapping.all_channels"}:
                mapping.update(status="configuration_gap", reason="active verified configuration is single rank/channel; retain for expanded configurations")
            elif pid.startswith("power.") or pid.startswith("reliability.ecc"):
                mapping.update(status="feature_enablement_unverified", reason="check generated controller configuration and expose feature handshake/status before execution")
            elif pid.startswith("flow.") or pid.startswith("initialization.") or pid.startswith("data."):
                mapping.update(status="driver_monitor_gap", reason="extend controlled stalls/reset/data/masks and independent monitor or scoreboard")
    assert len({x["id"] for x in items}) == len(items)
    return {"schema_version": "ddr4-verification-scope-v1", "status": "development_not_frozen",
            "policy": {"scope_admission": "specification/interface/architecture/verified-source behavior",
                       "not_admission_criteria": ["method ranking", "hit rate", "control discrimination", "hit-vector uniqueness", "minimum witness search"],
                       "platform_denominators": "fixed before execution by platform configuration/model; runtime evidence gaps make evaluation incomplete, never reduce denominator",
                       "freeze": "pin model/config/evidence before any new method comparison; never alter by observed method winner",
                       "search_feedback": "separate public projection/weights; never silently change evaluation denominator",
                       "correctness": "assertion opportunities and violations reported separately from behavior hits"},
            "sources": SOURCES, "items": items}


def configured_model(platform, config, model=None):
    """Declare applicability before execution, never from observed hit/evidence."""
    model = json.loads(json.dumps(model or catalogue()))
    model["active_configuration"] = {"platform": platform, "digest": hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest(),
                                     "maintenance_mode": "user_managed" if config.get("user_maintenance") or int(config.get("maintenance_at_ui", -1)) >= 0 else "autonomous"}
    # One scheduler/UI tick is the timing resolution for RTL boundary bins.
    # Nominal DDR lower bounds and the correctness oracle stay in CK.
    quantum = 1
    if platform in {"opendram", "vivado_xsim_mig"}:
        from .timing_profiles import rtl_timing_profile
        quantum = rtl_timing_profile(platform)["controller_tick_ck"]
    model["timing_boundary_policy"] = {"width_ck": quantum,
        "interval": "nominal <= delta < nominal + width_ck",
        "nominal_exact_count": "reported separately",
        "basis": "4:1 controller UI/DDR clock ratio" if quantum == 4 else "one native DDR CK"}
    for item in model["items"]:
        predicate = item.get("predicate") or {}
        if predicate.get("type") == "timing_pair" and predicate.get("boundary"):
            predicate["boundary_width_ck"] = quantum
            item["behavior"] = item["behavior"].replace("exact nominal boundary", "first legal timing interval (%d CK wide)" % quantum)
    if platform == "vivado_xsim_mig" and int(config.get("maintenance_at_ui", -1)) >= 0:
        for item in model["items"]:
            if item["id"] == ("maintenance.manual_refresh" if config.get("maintenance_kind", "refresh") == "refresh" else "maintenance.zq_traffic"):
                item["platforms"][platform].update(status="implemented", reason="predeclared user-managed variant; native request/ack, actual command bus and recovery checked")
            if item["predicate"] and item["predicate"]["type"] == "refresh_count":
                item["platforms"][platform].update(status="configuration_not_applicable", reason="autonomous refresh disabled by pre-run tREFI=0; cannot assess autonomous-period coverage")
    if platform == "vivado_xsim_mig" and (int(config.get("reset_after_requests", -1)) >= 0 or config.get("runtime_reset_actions")):
        for item in model["items"]:
            if item["id"] in {"initialization.reset_idle", "initialization.calibration_recovery"}:
                item["predicate"] = {"type": "reset_recovery", "scenario": item["id"]}
                item["platforms"][platform].update(status="implemented", reason="predeclared drain-then-system-reset, calibration transitions, epoch and post-reset service")
    return model


def _stream(trace, name):
    declaration = trace.metadata.get("streams", {}).get(name, {})
    if not declaration.get("complete") or not declaration.get("mapping_verified"):
        raise KeyError("complete mapped " + name + " stream")
    if name == "command" and not declaration.get("starts_closed"):
        raise KeyError("known initial bank state")


def _command_matches(command, selector):
    """Column variants share bus constraints; AP is not an explicit PRE."""
    cmd = command["cmd"]
    if selector == "CAS":
        return cmd in CAS_COMMANDS
    return cmd in ({"RD", "RDA"} if selector == "RD" else
                   {"WR", "WRA"} if selector == "WR" else
                   {"PRE", "PREA"} if selector == "PRE" else {selector})


def _precharge_all(command):
    return command["cmd"] == "PREA" or (command["cmd"] == "PRE" and command.get("a10") == 1)


def _pairs(trace, p):
    commands = _command_events(trace)
    _facts(commands)  # reject invalid bank/row command sequences before coverage
    values = trace.metadata.get("reference_timing", trace.metadata.get("timing", {}))
    bound = sum(values[k] for k in p["parameters"])
    result = []
    banks_per_group = int(trace.metadata.get("geometry", {}).get("banks_per_group", 4))
    group_count = (max((c.get("bank", -1) for c in commands), default=-1) // banks_per_group) + 1
    window = int(p["window"])
    histories = defaultdict(lambda: deque(maxlen=window))

    def group(command):
        if command.get("bank") is None or command["bank"] < 0:
            return (command["rank"], "rank")
        if p["scope"] == "bank":
            return (command["rank"], command["bank"])
        if p["scope"] in {"same_bg", "diff_bg"}:
            return (command["rank"], command["bank"] // banks_per_group)
        return (command["rank"], "rank")

    for b in commands:
        if _command_matches(b, p["second"]):
            target_banks = sorted({key[1] for key in histories
                                   if key[0] == b["rank"] and isinstance(key[1], int)}) if p["scope"] == "bank" and _precharge_all(b) else [b.get("bank")]
            for bank in target_banks:
                if bank is None or bank < 0:
                    keys = [(b["rank"], "rank")]
                elif p["scope"] == "bank":
                    keys = [(b["rank"], bank)]
                    if p["first"] == "PRE":
                        # PREA applies even to banks first observed after it.
                        # Keep its rank-wide history alongside explicit PRE.
                        keys.append((b["rank"], "rank"))
                elif p["scope"] == "same_bg":
                    keys = [(b["rank"], bank // banks_per_group)]
                elif p["scope"] == "diff_bg":
                    keys = [(b["rank"], bg) for bg in range(group_count) if bg != bank // banks_per_group]
                else:
                    keys = [(b["rank"], "rank")]
                candidates = [a for key in keys for a in histories.get(key, ()) if _command_matches(a, p["first"])]
                candidates.sort(key=lambda a: a["cycle"])
                if p["first"] == p["second"] == "ACT" and p["scope"] in {"same_bg", "diff_bg"}:
                    candidates = [a for a in candidates if a["bank"] != bank]
                if len(candidates) < window:
                    continue
                a = candidates[-window]
                # ACT/column -> explicit PRE checks belong to the currently
                # open epoch, not a stale service before PRE/REF/re-activation.
                stale = p["second"] == "PRE" and (a["cmd"] in {"RDA", "WRA"} or a.get("auto_precharge"))
                if not stale:
                    result.append((b["cycle"], b["cycle"] - a["cycle"], bound))
        if _command_matches(b, p["first"]):
            histories[group(b)].append(b)
        if (p["scope"] == "bank" and p["second"] == "PRE" and
                p["first"] in {"ACT", "RD", "WR", "CAS"}):
            # Recovery-to-PRE opportunities belong to the current open epoch.
            # Closed banks must not reappear in a later PREA opportunity.
            if _precharge_all(b) or b["cmd"] == "REF":
                for key in list(histories):
                    if key[0] == b["rank"]:
                        del histories[key]
            elif (b["cmd"] == "PRE" or b["cmd"] in {"RDA", "WRA"} or
                  b["cmd"] in CAS_COMMANDS and b.get("auto_precharge")):
                histories.pop((b["rank"], b["bank"]), None)
    return result


def _auto_precharge_pairs(trace):
    """AP recovery is max(tRAS, read/write recovery) + tRP, not CAS->tRP.

    A new ACT in another bank/rank cannot discharge this obligation. Check a
    rank-wide REF against every pending bank before discharging the obligations.
    """
    timing = trace.metadata.get("auto_precharge_timing", trace.metadata.get("reference_timing", trace.metadata.get("timing", {})))
    opened, pending, result = {}, {}, []
    for c in _command_events(trace):
        key = (c["rank"], c["bank"])
        if c["cmd"] == "ACT":
            if key in pending:
                ap, earliest = pending.pop(key)
                result.append((c["cycle"], c["cycle"] - ap["cycle"], earliest - ap["cycle"], ap["cmd"]))
            opened[key] = c["cycle"]
        elif c["cmd"] in CAS_COMMANDS and (c["cmd"] in {"RDA", "WRA"} or c.get("auto_precharge")):
            direction = "RDA" if c["cmd"].startswith("RD") else "WRA"
            recovery = timing["nRTP"] if direction == "RDA" else timing["nCWL"] + timing["nBL"] + timing["nWR"]
            earliest = max(opened[key] + timing["nRAS"], c["cycle"] + recovery) + timing["nRP"]
            pending[key] = ({**c, "cmd": direction}, earliest)
            del opened[key]
        elif c["cmd"] in {"REF", "ZQC"}:
            for k in [k for k in pending if k[0] == c["rank"]]:
                ap, earliest = pending.pop(k)
                result.append((c["cycle"], c["cycle"] - ap["cycle"], earliest - ap["cycle"], ap["cmd"]))
            opened = {k: v for k, v in opened.items() if k[0] != c["rank"]}
        elif _precharge_all(c):
            opened = {k: v for k, v in opened.items() if k[0] != c["rank"]}
        elif c["cmd"] == "PRE":
            opened.pop(key, None)
    return result


def _refresh_bank_violations(trace):
    _stream(trace, "command")
    opened, violations = set(), []
    for c in _command_events(trace):
        key = (c["rank"], c["bank"])
        if c["cmd"] == "ACT":
            opened.add(key)
        elif c["cmd"] in {"REF", "ZQC"}:
            active = sorted(bank for rank, bank in opened if rank == c["rank"])
            if active:
                violations.append({"id": "refresh_requires_closed_banks" if c["cmd"] == "REF" else "zq_requires_closed_banks", "cycle": c["cycle"], "rank": c["rank"], "open_banks": active})
            if c["cmd"] == "REF":
                opened = {k for k in opened if k[0] != c["rank"]}
        elif _precharge_all(c):
            opened = {k for k in opened if k[0] != c["rank"]}
        elif c["cmd"] == "PRE" or c["cmd"] in {"RDA", "WRA"} or (c["cmd"] in CAS_COMMANDS and c.get("auto_precharge")):
            opened.discard(key)
    return violations


def _zq_report(trace):
    """Independent bus precondition/recovery checks, including A10 ZQ variant."""
    _stream(trace, "command")
    commands = _command_events(trace)
    timing = trace.metadata.get("reference_timing", trace.metadata.get("timing", {}))
    violations, opportunities = [], 0
    for index, zq in enumerate(commands):
        if zq["cmd"] != "ZQC":
            continue
        bound = timing["nZQoper" if zq["a10"] else "nZQCS"]
        prior = [c for c in commands[:index] if c["rank"] == zq["rank"] and c["cmd"] in {"PRE", "PREA"}]
        # Every bank precharged recently must finish recovery before calibration.
        latest = {}
        for c in prior:
            latest[c["bank"] if not _precharge_all(c) else "all"] = c
        for pre in latest.values():
            if zq["cycle"] - pre["cycle"] < timing["nRP"]:
                violations.append({"id": "precharge_to_zq", "cycle": zq["cycle"], "delta": zq["cycle"] - pre["cycle"], "minimum": timing["nRP"]})
        following = next((c for c in commands[index + 1:] if c["rank"] == zq["rank"]), None)
        if following:
            opportunities += 1
            if following["cycle"] - zq["cycle"] < bound:
                violations.append({"id": "zq_recovery", "cycle": following["cycle"], "delta": following["cycle"] - zq["cycle"], "minimum": bound, "a10": zq["a10"]})
    return {"status": "fail" if violations else "pass" if opportunities else "not_exercised", "opportunities": opportunities, "violations": violations}


def _maintenance_report(trace):
    """Check native request pulse count independently of point hit coverage."""
    if not trace.metadata.get("maintenance_control_observed") or trace.metadata.get("refresh_origin") != "external":
        return {"status": "not_exercised", "violations": []}
    maintenance = 2 if trace.metadata.get("maintenance_kind") == "zq" else 1
    requests = [e for e in trace.events if e.payload.get("kind") == "maintenance_request" and e.payload.get("maintenance") == maintenance]
    cancellations = [e for e in trace.events if e.payload.get("kind") == "maintenance_cancelled" and e.payload.get("maintenance") == maintenance]
    if cancellations and trace.metadata.get("reset_policy") == "cancel_on_reset":
        reset = _reset_report(trace)
        if reset["status"] != "pass":
            return {"status":"no_evidence","violations":[],"reason":"maintenance cancellation requires validated reset"}
        for cancelled in cancellations:
            prior = next((r for r in reversed(requests) if r.cycle <= cancelled.cycle),None)
            assertion = next((e for e in trace.events if e.payload.get("kind")=="reset_asserted" and e.cycle>=cancelled.cycle),None)
            if prior is None or assertion is None:
                return {"status":"fail","violations":[{"id":"unmatched_maintenance_cancellation"}]}
            requests.remove(prior)
    acks = [e for e in trace.events if e.payload.get("kind") == "maintenance_ack" and e.payload.get("maintenance") == maintenance]
    if not requests:
        return {"status": "pass" if cancellations else "not_exercised", "violations": [], "cancelled":len(cancellations)}
    refs = [e for e in trace.events if e.kind == ("REF" if maintenance == 1 else "ZQC")]
    sampled_high = trace.metadata.get("native_run_end", {}).get("external_refresh_requests" if maintenance == 1 else "external_zq_requests")
    violations = []
    if sampled_high != len(requests):
        violations.append({"id": "native_maintenance_request_not_single_cycle", "sampled_high_ui_cycles": sampled_high, "requests": len(requests)})
    if len(acks) != len(requests) or len(refs) != len(requests):
        violations.append({"id": "single_rank_user_maintenance_count", "requests": len(requests), "acks": len(acks), "commands": len(refs)})
    if len(acks) == len(requests) == len(refs) and any(not (r.cycle <= c.cycle <= a.cycle + 8) for r, c, a in zip(requests, refs, acks)):
        violations.append({"id": "native_maintenance_request_command_ack_order"})
    return {"status": "fail" if violations else "pass", "violations": violations,
            "scope": "single-rank user-managed native REF/ZQ, one UI-cycle request then independent bus and ack"}


def _reset_report(trace):
    if trace.metadata.get("reset_policy") == "cancel_on_reset":
        kinds = ("reset_interrupted","reset_asserted","reset_calibration_lost","reset_deasserted","reset_recovered")
        rows = {k:[e for e in trace.events if e.payload.get("kind")==k] for k in kinds}
        if any(len(v)!=1 for v in rows.values()):
            return {"status":"no_evidence","violations":[],"reason":"interrupted reset requires interruption, pulse and recalibration"}
        interruption,assertion,lost,release,recovery=(rows[k][0] for k in kinds)
        cancelled={e.payload["request_id"] for e in trace.events if e.payload.get("kind")=="request_cancelled"}
        pending={e.payload["request_id"] for e in trace.events if e.kind=="request" and e.payload["op"]=="READ" and e.cycle<=interruption.cycle}
        pending-={e.payload["request_id"] for e in trace.events if e.kind=="completed" and e.cycle<=interruption.cycle}
        pending|={e.payload["request_id"] for e in trace.events if e.kind=="request" and e.payload["op"]=="WRITE" and e.cycle<=interruption.cycle}
        pending-={e.payload["request_id"] for e in trace.events if e.kind in {"WR","WRA"} and e.cycle<=interruption.cycle}
        violations=[]
        if not (interruption.cycle<=assertion.cycle<=lost.cycle<release.cycle<recovery.cycle):violations.append({"id":"reset_control_order"})
        if cancelled!=pending:violations.append({"id":"reset_cancellation_identity"})
        if assertion.payload["sys_rst"]!=1 or release.payload["sys_rst"]!=0 or recovery.payload["calibrated"]!=1:violations.append({"id":"reset_pin_calibration"})
        if any(e.kind in {"request","completed","RD","WR"} and assertion.cycle<=e.cycle<recovery.cycle for e in trace.events):violations.append({"id":"payload_during_reset"})
        return {"status":"fail" if violations else "pass","violations":violations,"cancelled":sorted(cancelled),"retried":[],"epochs":2}
    kinds = ("reset_drained", "reset_asserted", "reset_calibration_lost", "reset_deasserted", "reset_recovered")
    observed = {k: [e for e in trace.events if e.payload.get("kind") == k] for k in kinds}
    if not any(observed.values()):
        return {"status": "no_evidence" if trace.metadata.get("reset_policy") == "drain_then_reset" else "not_exercised", "violations": []}
    count = len(observed["reset_asserted"])
    if not count or any(len(events) != count for events in observed.values()):
        return {"status": "no_evidence", "violations": [], "reason": "requires drain, reset pulse, calibration loss and recovery for every reset"}
    if count > 1:
        from dataclasses import replace
        reports=[]
        for index in range(count):
            selected={id(observed[k][index]) for k in kinds}
            events=[e for e in trace.events if e.payload.get("kind") not in kinds or id(e) in selected]
            reports.append(_reset_report(replace(trace,events=events)))
        violations=[{**v,"reset_index":i} for i,r in enumerate(reports) for v in r["violations"]]
        if any(observed["reset_recovered"][i].cycle >= observed["reset_drained"][i+1].cycle for i in range(count-1)):
            violations.append({"id":"overlapping_reset_recovery"})
        return {"status":"no_evidence" if any(r["status"]=="no_evidence" for r in reports) else "fail" if violations else "pass",
            "violations":violations,"epochs":count+1,"cancelled":[],"retried":[],
            "scope":"each drain-then-reset: system pin, recalibration, independent CAS/read drain and global lifecycle; old data invalidated"}
    drain, assertion, lost, release, recovery = (observed[k][0] for k in kinds)
    for event, fields in ((drain, {"submitted", "pending_reads", "accepted_writes", "served_writes"}),
                          (assertion, {"sys_rst", "epoch"}), (release, {"sys_rst"}),
                          (recovery, {"calibrated", "epoch"})):
        if not fields.issubset(event.payload):
            return {"status": "no_evidence", "violations": [], "reason": "reset observation fields missing"}
    violations = []
    if not (drain.cycle <= assertion.cycle <= lost.cycle <= recovery.cycle and assertion.cycle < release.cycle < recovery.cycle):
        violations.append({"id": "reset_control_order"})
    if (assertion.payload["sys_rst"] != 1 or release.payload["sys_rst"] != 0 or
            recovery.payload["calibrated"] != 1 or recovery.payload["epoch"] != assertion.payload["epoch"] + 1):
        violations.append({"id": "reset_pin_calibration_epoch"})
    prefix = [e for e in trace.events if e.kind == "request" and e.cycle < assertion.cycle]
    reads = {e.payload["request_id"] for e in prefix if e.payload["op"] == "READ"}
    returned = {e.payload["request_id"] for e in trace.events if e.kind == "completed" and e.cycle < assertion.cycle
                and e.payload["request_id"] in reads}
    writes = sum(e.payload.get("burst_length",1) for e in prefix if e.payload["op"] == "WRITE")
    bus_writes = sum(e.kind in {"WR", "WRA"} and e.cycle < assertion.cycle for e in trace.events)
    if (reads != returned or writes != bus_writes or drain.payload["submitted"] != len(prefix) or
            drain.payload["pending_reads"] or drain.payload["accepted_writes"] != writes or drain.payload["served_writes"] != writes):
        violations.append({"id": "reset_before_independent_drain"})
    if trace.metadata.get("completion_scope") == "all_requests":
        completed = {e.payload["request_id"] for e in trace.events if e.kind == "completed" and e.cycle < assertion.cycle}
        if completed != {e.payload["request_id"] for e in prefix}:
            violations.append({"id":"reset_before_axi_responses_drained"})
    if any(e.kind in {"request", "completed", "RD", "WR"} and assertion.cycle <= e.cycle < recovery.cycle for e in trace.events):
        violations.append({"id": "payload_during_reset_recovery"})
    return {"status": "fail" if violations else "pass", "violations": violations,
            "epochs": 2, "cancelled": [], "retried": [],
            "scope": "single drain-then-reset; system pin, recalibration, independent prefix CAS/read drain and global lifecycle; old data invalidated"}


def predicate(trace, p):
    kind = p["type"]
    if kind == "native_event":
        return _predicate(trace, p)[1]
    if kind == "reset_recovery":
        if _reset_report(trace)["status"] == "no_evidence":
            raise KeyError("complete native reset/calibration and drain observations")
        recovered = [e for e in trace.events if e.payload.get("kind") == "reset_recovered"]
        # Trigger coverage is independent from the correctness verdict.
        return sum(any(c.kind in CAS_COMMANDS and c.cycle > r.cycle for c in trace.events)
                   and any(c.kind == "request" and c.payload.get("epoch") == r.payload["epoch"] for c in trace.events)
                   for r in recovered)
    if kind == "manual_maintenance":
        if trace.metadata.get("maintenance_control_observed") is not True:
            raise KeyError("native maintenance request/ack stream")
        requested = [e for e in trace.events if e.payload.get("kind") == "maintenance_request" and e.payload.get("maintenance") == p["maintenance"]]
        acks = [e for e in trace.events if e.payload.get("kind") == "maintenance_ack" and e.payload.get("maintenance") == p["maintenance"]]
        if p["maintenance"] == 1:
            _stream(trace, "command")
            refs = [c for c in _command_events(trace) if c["cmd"] == "REF"]
            return sum(any(a.cycle >= r.cycle and any(r.cycle <= c["cycle"] <= a.cycle + 8 for c in refs) for a in acks) for r in requested)
        _stream(trace, "command")
        commands = _command_events(trace)
        report = _zq_report(trace)
        if report["violations"] or _refresh_bank_violations(trace):
            return 0
        zqs = [c for c in commands if c["cmd"] == "ZQC"]
        cas = [c for c in commands if c["cmd"] in CAS_COMMANDS]
        return sum(any(a.cycle >= r.cycle and any(r.cycle <= z["cycle"] <= a.cycle + 8
                   and any(c["rank"] == z["rank"] and 0 < z["cycle"] - c["cycle"] <= 2048 for c in cas)
                   and any(c["rank"] == z["rank"] and 0 < c["cycle"] - z["cycle"] <= 2048 for c in cas)
                   for z in zqs) for a in acks) for r in requested)
    if kind == "axi_data":
        if "data_scoreboard" not in trace.metadata:
            raise KeyError("independent byte-addressed AXI scoreboard")
        return trace.metadata["data_scoreboard"]["coverage"].get(p["scenario"], 0)
    if kind == "axi_observation":
        if trace.metadata.get("axi_lifecycle", {}).get("status") != "pass":
            raise KeyError("independent complete AXI pin lifecycle and stability monitor")
        scenario = p["scenario"]
        if scenario.startswith("flow."):
            channels = {"AW", "AR"} if scenario == "flow.request_stability" else {"W"} if scenario == "flow.wdf_stability" else {"R", "B"}
            stalls = [e for e in trace.events if e.kind == "rtl_event" and e.payload.get("key") == "od:axi:pin:stall" and e.payload.get("channel") in channels]
            if scenario == "flow.response_resume":
                last_completion = {}
                for event in trace.events:
                    if event.kind == "completed":
                        op = event.payload["op"]
                        last_completion[op] = max(last_completion.get(op, event.cycle), event.cycle)
                return sum(last_completion.get("READ" if e.payload["channel"] == "R" else "WRITE", e.cycle) > e.cycle
                           for e in stalls)
            return len(stalls)
        pending, count = {}, 0
        for e in trace.events:
            if e.kind == "request":
                key = (e.payload["axi_id"], e.payload["op"])
                if scenario == "interface.multi_source":
                    count += any(x["source_id"] != e.payload["source_id"] for x in pending.values())
                elif scenario == "interface.same_id_order":
                    count += any((x["axi_id"], x["op"]) == key for x in pending.values())
                pending[e.payload["request_id"]] = e.payload
            elif e.kind == "completed":
                if scenario == "interface.different_id_reorder":
                    count += any(x["axi_id"] != e.payload["axi_id"] for rid, x in pending.items() if rid != e.payload["request_id"] and x["time"] < pending[e.payload["request_id"]]["time"])
                pending.pop(e.payload["request_id"])
        return count
    if kind in {"queue_depth", "queue_mode", "refresh_write_drain"}:
        if "queue" not in trace.metadata.get("streams_native", []):
            raise KeyError("native queue snapshots")
        queues = [e for e in trace.events if e.kind == "queue"]
        if kind == "queue_depth":
            return sum(int(e.payload[p["field"]]) >= p["minimum"] for e in queues)
        mode, count = None, 0
        for e in trace.events:
            if e.kind == "queue":
                new = e.payload["write_mode"]
                count += kind == "queue_mode" and mode is not None and mode != new and new == p["value"]
                mode = new
            elif kind == "refresh_write_drain" and e.kind == "scheduler" and mode is True:
                count += e.payload.get("path") == "refresh" and e.payload.get("result") == "overlap"
        if kind == "refresh_write_drain" and "scheduler" not in trace.metadata.get("streams_native", []):
            raise KeyError("native refresh arbitration")
        return count
    if kind == "native_enqueue":
        if "scheduler" not in trace.metadata.get("streams_native", []):
            raise KeyError("native enqueue instrumentation")
        return sum(e.kind == "scheduler" and e.payload.get("path") == "enqueue" and e.payload.get("result") == p["result"] for e in trace.events)
    if kind in {"event", "backpressure_recovery"}:
        if "backpressure" not in trace.metadata.get("streams_native", []):
            raise KeyError("native backpressure stream")
        if kind == "event":
            return sum(e.kind == p["kind"] for e in trace.events)
        _stream(trace, "request")
        blocked, count = set(), 0
        for e in trace.events:
            if e.kind == "backpressure":
                blocked.add(e.payload["request_id"])
            elif e.kind == "request" and e.payload["request_id"] in blocked:
                count += 1
                blocked.remove(e.payload["request_id"])
        return count
    if kind == "fcov_key_at_least":
        _stream(trace, "rtl_event")
        return _predicate(trace, p)[1]
    if kind == "data_check_opportunity":
        if trace.metadata.get("data_readback_observed") is not True:
            raise KeyError("independent write/read data scoreboard")
        return sum(e.kind in {"completed", "read_beat"} and e.payload.get("checked") == 1 for e in trace.events)
    if kind == "lifecycle_opportunity":
        _stream(trace, "request")
        if trace.metadata.get("expected_requests") is None or "completed" not in trace.metadata.get("streams_native", []):
            raise KeyError("expected manifest and native completion capture")
        return sum(e.kind == "request" for e in trace.events)
    _stream(trace, "command")
    commands = _command_events(trace)
    facts = _facts(commands)
    if kind == "command":
        return sum(c["cmd"] == p["cmd"] or (p["cmd"] in {"RDA", "WRA"} and c["cmd"] == p["cmd"][:-1]
                   and c.get("auto_precharge") == 1) or (p["cmd"] == "PREA" and c["cmd"] == "PRE" and c.get("a10") == 1) for c in commands)
    if kind in {"first_read", "first_write"}:
        return sum(c["cmd"].startswith("RD" if kind == "first_read" else "WR") for c in facts["first_cas"])
    if kind == "timing_pair":
        width = int(p.get("boundary_width_ck", 1))
        if width not in (1, 4):
            raise ValueError("timing boundary width must be one CK or one 4-CK UI")
        return sum(bound <= delta < bound + width if p["boundary"] else delta >= bound
                   for _, delta, bound in _pairs(trace, p))
    if kind == "refresh_with_traffic":
        window = int(p["window_cycles"])
        return sum(any(x["rank"] == r["rank"] and 0 < r["cycle"] - x["cycle"] <= window for x in facts["cas"])
                   and any(x["rank"] == r["rank"] and 0 < x["cycle"] - r["cycle"] <= window for x in facts["cas"]) for r in facts["refs"])
    if kind == "auto_precharge_recovery":
        return sum(delta >= bound and direction == p["direction"] for _, delta, bound, direction in _auto_precharge_pairs(trace))
    if kind == "cas_pair":
        return sum(a["cmd"].startswith(p["first"]) and b["cmd"].startswith(p["second"]) and a["rank"] == b["rank"]
                   and (p["scope"] != "same_bank" or a["bank"] == b["bank"])
                   and (p["scope"] != "same_bg" or a["bank"] // 4 == b["bank"] // 4)
                   and (p["scope"] != "diff_bg" or a["bank"] // 4 != b["bank"] // 4)
                   for a, b in zip(facts["cas"], facts["cas"][1:]))
    if kind in {"refresh_count", "refresh_resume"}:
        if kind == "refresh_count" and trace.metadata.get("refresh_origin") != "autonomous":
            if trace.metadata.get("refresh_origin") == "external":
                return 0
            raise KeyError("refresh origin")
        if kind == "refresh_count":
            return int(len(facts["refs"]) >= p["minimum"])
        count = 0
        for ref in facts["refs"]:
            following = next((c for c in facts["cas"] if c["rank"] == ref["rank"] and c["cycle"] > ref["cycle"]), None)
            count += following is not None and following["cmd"].startswith(p["direction"])
        return count
    return _predicate(trace, p)[1]


def evaluate(trace, model=None, timing_profile=None):
    """Evaluate reset-separated epochs without pairing commands across reset."""
    boundaries = [i for i, e in enumerate(trace.events) if e.payload.get("kind") == "reset_asserted"]
    if not boundaries:
        return _evaluate_epoch(trace, model, timing_profile)
    from dataclasses import replace
    reports = []
    for start, end in zip([0] + boundaries, boundaries + [len(trace.events)]):
        part = replace(trace, events=trace.events[start:end])
        reports.append(_evaluate_epoch(part, model, timing_profile))
    result = reports[0]
    result["trace_digest"] = trace.digest()
    result["reset_epochs"] = len(reports)
    result["epoch_policy"] = "command state, timing and sequences restart at observed reset; lifecycle remains global"
    for index, row in enumerate(result["bins"]):
        rows = [r["bins"][index] for r in reports]
        row["count"] = sum(r["count"] for r in rows)
        if "nominal_exact_count" in row:
            row["nominal_exact_count"] = sum(r.get("nominal_exact_count", 0) for r in rows)
        states = {r["status"] for r in rows}
        row["status"] = next((s for s in ("invalid", "no_evidence", "hit", "miss", "scope_gap") if s in states))
    result["missing_evidence_ids"] = [r["id"] for r in result["bins"] if r["status"] in {"invalid", "no_evidence"}]
    result["evaluation_status"] = "incomplete" if result["missing_evidence_ids"] else "complete"
    for item in (model or catalogue())["items"]:
        if (item["platforms"][trace.backend_id]["status"] == "implemented" and item["predicate"]
                and item["predicate"]["type"] in {"reset_recovery", "axi_data"}):
            row = next(r for r in result["bins"] if r["id"] == item["id"])
            try:
                count = predicate(trace, item["predicate"])
                row.update(count=count, status="hit" if count else "miss")
                row.pop("reason", None)
            except KeyError as exc:
                row.update(count=0, status="no_evidence", reason=str(exc))
    result["missing_evidence_ids"] = [r["id"] for r in result["bins"] if r["status"] in {"invalid", "no_evidence"}]
    result["evaluation_status"] = "incomplete" if result["missing_evidence_ids"] else "complete"
    checks = result["correctness"]
    checks["lifecycle"] = integrity_report(trace)
    checks["reset"] = _reset_report(trace)
    if checks["reset"]["status"] == "no_evidence":
        result["missing_evidence_ids"].append("correctness.reset")
        result["evaluation_status"] = "incomplete"
    for name in ("existing_timing_subset", "scope_timing", "bank_protocol", "maintenance", "zq_recovery"):
        parts = [r["correctness"][name] for r in reports]
        # Capture all parts before replacing the first (result aliases reports[0]).
        merged = dict(parts[0])
        merged["violations"] = [v for p in parts for v in p.get("violations", [])]
        if "status" in merged:
            statuses = {p["status"] for p in parts}
            merged["status"] = next(s for s in ("fail", "no_evidence", "pass", "checked", "not_exercised") if s in statuses)
        if "opportunities" in merged:
            merged["opportunities"] = sum(p["opportunities"] for p in parts)
        if name == "existing_timing_subset":
            merged["checked_pairs"] = dict(sum((Counter(p["checked_pairs"]) for p in parts), Counter()))
        if name == "scope_timing":
            merged["checks"] = {}
            for key in parts[0]["checks"]:
                items = [p["checks"][key] for p in parts]
                status = next(s for s in ("invalid", "no_evidence", "exercised", "not_exercised") if any(p["status"] == s for p in items))
                merged["checks"][key] = {"status": status, "opportunities": sum(p.get("opportunities", 0) for p in items)}
        checks[name] = merged
    if trace.metadata.get("reset_policy") == "cancel_on_reset":
        checks["maintenance"] = _maintenance_report(trace)
    data = [r["correctness"]["data"] for r in reports]
    checks["data"] = {**data[0], "checked_responses": sum(p["checked_responses"] for p in data),
        "status": next(s for s in ("fail", "not_observable", "pass", "not_exercised") if any(p["status"] == s for p in data))}
    return result


def _evaluate_epoch(trace, model=None, timing_profile=None):
    model = model or catalogue()
    source_trace_digest = trace.digest()
    if timing_profile is not None:
        from dataclasses import replace
        if timing_profile["platform"] != trace.backend_id:
            raise ValueError("timing profile/platform mismatch")
        trace = replace(trace, metadata={**trace.metadata, "reference_timing": timing_profile["timing"],
                                        "auto_precharge_timing": timing_profile["auto_precharge_timing"],
                                        "geometry": timing_profile["geometry"]})
    result = []
    for item in model["items"]:
        mapping = item["platforms"][trace.backend_id]
        row = {"id": item["id"], "family": item["family"], "level": item["level"], "status": "scope_gap", "count": 0}
        if mapping["status"] == "implemented":
            try:
                count = predicate(trace, item["predicate"])
                row.update(status="hit" if count else "miss", count=count)
                p = item.get("predicate") or {}
                if p.get("type") == "timing_pair" and p.get("boundary"):
                    row.update(boundary_width_ck=p.get("boundary_width_ck", 1),
                        nominal_exact_count=sum(d == b for _, d, b in _pairs(trace, p)))
            except KeyError as exc:
                row.update(status="no_evidence", reason=str(exc))
            except (ValueError, TypeError) as exc:
                row.update(status="invalid", reason=str(exc))
        result.append(row)
    timing_checks, violations = {}, []
    for item in model["items"]:
        p = item["predicate"]
        if not p or p["type"] != "timing_pair" or p["boundary"]:
            continue
        try:
            _stream(trace, "command")
            pairs = _pairs(trace, p)
            timing_checks[item["id"]] = {"status": "exercised" if pairs else "not_exercised", "opportunities": len(pairs)}
            violations.extend({"id": item["id"], "cycle": c, "delta": d, "minimum": b} for c, d, b in pairs if d < b)
        except KeyError as exc:
            timing_checks[item["id"]] = {"status": "no_evidence", "reason": str(exc)}
        except ValueError as exc:
            timing_checks[item["id"]] = {"status": "invalid", "reason": str(exc)}
    try:
        _stream(trace, "command")
        ap_pairs = _auto_precharge_pairs(trace)
        timing_checks["auto_precharge_recovery"] = {"status": "exercised" if ap_pairs else "not_exercised", "opportunities": len(ap_pairs)}
        violations.extend({"id": "auto_precharge_recovery", "cycle": c, "delta": d, "minimum": b, "source": direction}
                          for c, d, b, direction in ap_pairs if d < b)
    except (KeyError, ValueError) as exc:
        timing_checks["auto_precharge_recovery"] = {"status": "no_evidence", "reason": str(exc)}
    checked_data = [e for e in trace.events if e.kind in {"completed", "read_beat"} and e.payload.get("checked") == 1]
    data_observed = trace.metadata.get("data_readback_observed") is True
    denominator = [x["id"] for x in model["items"] if x["platforms"][trace.backend_id]["status"] == "implemented"]
    missing = [x["id"] for x in result if x["status"] in {"no_evidence", "invalid"}]
    try:
        protocol = {"status": "checked", "violations": _refresh_bank_violations(trace)}
    except KeyError as exc:
        protocol = {"status": "no_evidence", "reason": str(exc), "violations": []}
    try:
        zq = _zq_report(trace)
    except KeyError as exc:
        zq = {"status": "no_evidence", "reason": str(exc), "violations": []}
    reset = _reset_report(trace)
    if reset["status"] == "no_evidence":
        missing.append("correctness.reset")
    return {"backend": trace.backend_id, "trace_digest": source_trace_digest,
            "timing_profile": timing_profile,
            "evaluation_status": "incomplete" if missing else "complete",
            "denominator": {"count": len(denominator), "ids": denominator, "policy": "predeclared platform mapping; never filtered by runtime evidence"},
            "missing_evidence_ids": missing,
            "model_digest": hashlib.sha256(json.dumps(model, sort_keys=True).encode()).hexdigest(),
            "evaluator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), "bins": result,
            "correctness": {"lifecycle": integrity_report(trace), "existing_timing_subset": timing_report(trace),
                            "scope_timing": {"checks": timing_checks, "violations": violations},
                            "bank_protocol": protocol,
                            "maintenance": _maintenance_report(trace),
                            "zq_recovery": zq,
                            "reset": reset,
                            "data": {"status": ("fail" if any(e.payload.get("match") != 1 for e in checked_data) else "pass" if checked_data else "not_exercised") if data_observed else "not_observable",
                                     "checked_responses": len(checked_data),
                                     "reason": "requires independent write-data/read-data scoreboard; transaction completion alone is insufficient"}}}


def failed(report):
    return (report.get("evaluation_status") == "incomplete"
            or any(x["status"] == "invalid" for x in report["bins"])
            or correctness_failed(report))


def correctness_failed(report):
    """DUT verdict is independent from absent observations or trace hashes."""
    checks = report["correctness"]
    return (checks["lifecycle"]["status"] == "fail"
            or checks["existing_timing_subset"]["status"] == "fail"
            or bool(checks["scope_timing"]["violations"])
            or bool(checks.get("bank_protocol", {}).get("violations"))
            or checks.get("maintenance", {}).get("status") == "fail"
            or checks.get("zq_recovery", {}).get("status") == "fail"
            or checks.get("reset", {}).get("status") == "fail"
            or checks["data"]["status"] == "fail")








