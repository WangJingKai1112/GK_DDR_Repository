"""Platform adapters and CLI for shared request-program search and diagnostics."""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Mapping
import json
import os
from pathlib import Path
import random
import time
from dataclasses import replace

from .. import scope
from ..addressing import decode
from ..backends import load_capability
from ..contracts import TraceEvent
from ..ir import WorkloadIR
from ..platform_matrix import backend as make_backend
from .protocol import ROOT, digest, sha, write
from .relations import histogram, validate_block
from .bridge import ExecutionBudget, suffix_replay_signature, plan, protected_request_addresses

SCOPE = ROOT / "benchmark"
PLATFORMS = ("ramulator2", "opendram", "vivado_xsim_mig")


def semantic_candidate_digest(workload: WorkloadIR, suffix=None, *, bridge=False,
                              separate_suffix=False, budget=None) -> str:
    """Identify execution semantics, not presentation names or search metadata."""
    def block_payload(block):
        requests = []
        for request in block.requests:
            value = request.as_dict()
            if not any(r.dependencies for r in block.requests):
                value.pop("label", None)
            requests.append(value)
        return {
            "requests": requests,
            "timing": block.timing.as_dict(),
            "precondition": block.precondition.as_dict(),
            "postcondition": dict(block.postcondition),
            **({"maintenance_actions": [{**a, "after_request": next(i for i,r in enumerate(block.requests) if r.label==a["after_request"])}
                 for a in block.metadata["maintenance_actions"]]} if block.metadata.get("maintenance_actions") else {}),
            **({"reset_after_requests":block.metadata["reset_after_requests"]}
               if "reset_after_requests" in block.metadata else {}),
        }

    def workload_payload(value):
        # Proposal IDs, parents, and operator labels are ledger provenance, not
        # runtime input. Preserve only top-level metadata that changes execution.
        runtime_keys = ("address_mapping", "drain_block_boundaries", "initial_delay_cycles", "block_boundary_waits_ck",
                        "block_boundary_not_before_ck", "post_refresh_boundaries")
        return {
            "schema_version": value.schema_version,
            "runtime_metadata": {key: value.metadata[key] for key in runtime_keys
                                 if key in value.metadata},
            "blocks": [block_payload(block) for block in value.blocks],
        }

    return digest({
        "workload": workload_payload(workload),
        "suffix": workload_payload(suffix) if isinstance(suffix, WorkloadIR)
                  else block_payload(suffix) if suffix is not None else None,
        "bridge": bridge,
        "separate_suffix": separate_suffix,
        "budget": budget.as_dict() if budget is not None else None,
    })


class SavedTraces(Mapping):
    """Retain trace headers in memory; read saved events only when requested."""

    def __init__(self):
        self.saved = {}

    def store(self, key, trace, path):
        # Failed launches can leave a trace before the backend saved it.
        if not path.exists():
            with path.open("w") as stream:
                for event in trace.events:
                    stream.write(json.dumps(event.as_dict(), sort_keys=True) + "\n")
        self.saved[key] = (replace(trace, events=[]), path)

    def __getitem__(self, key):
        header, path = self.saved[key]
        with path.open() as stream:
            events = [TraceEvent(**json.loads(line)) for line in stream if line.strip()]
        return replace(header, events=events)

    def __iter__(self):
        return iter(self.saved)

    def __len__(self):
        return len(self.saved)


class LocalSearchEvaluator:
    """Real replay, platform-local coverage/correctness feedback and budget ledger."""

    def __init__(self, platform: str, seed: int, out: Path, *, evaluations: int, max_requests: int, resume=False, configuration=None):
        if platform not in PLATFORMS:
            raise ValueError(f"unsupported platform: {platform}")
        self.platform, self.seed = platform, seed
        self.model_dir = SCOPE / platform
        if configuration is not None:
            if not configuration or Path(configuration).name != configuration:
                raise ValueError("unknown platform configuration")
            self.model_dir = self.model_dir / "configurations" / configuration
            if not (self.model_dir / "config.json").is_file():
                raise ValueError("unknown platform configuration")
        self.model = json.loads((self.model_dir / "public_model.json").read_text())
        self.local_model = json.loads((self.model_dir / "model.json").read_text())
        self.config = json.loads((self.model_dir / "config.json").read_text())
        self.denominator = [item["id"] for item in self.local_model["items"]
                            if item["platforms"][platform]["status"] == "implemented"]
        self.public_ids = [item["id"] for item in self.model["items"]]
        if not self.public_ids or set(self.public_ids) != set(self.denominator):
            raise ValueError(f"search model must contain every implemented scope-v2 point for {platform}")
        self.capability = load_capability(ROOT / "configs/platforms" / f"{platform}.json")
        from ..backends import opendram_capability, mig_capability
        if platform == "opendram":
            self.capability = opendram_capability(transactions=True)
        elif platform == "vivado_xsim_mig":
            self.capability = mig_capability(payloads=True, transactions=self.config.get("interface") == "axi4")
        self.backend = None if platform == "ramulator2" else make_backend(platform, self.config)
        if self.config.get("ecc_fault_injection"):
            self.capability = self.backend.capability
        self.limit, self.max_requests = evaluations, max_requests
        self.platform_cycle_budget = int(self.config.get("max_cycles", self.config.get("horizon_ui_cycles", 0)))
        if platform == "opendram":
            self.platform_cycle_budget *= 4
        elif platform == "vivado_xsim_mig":
            self.platform_cycle_budget = int(self.config.get("horizon_ui_cycles", 0)) * 4
        self.measurement_tolerance_budget = 4 if platform == "opendram" else 0
        self.reset_overhead_budget = (
            int(self.config.get("reset_calibration_budget_ck", 6000))
            * int(self.config.get("max_runtime_resets", 1))
            if platform == "vivado_xsim_mig" and (self.config.get("runtime_reset_actions") or int(self.config.get("reset_after_requests", -1)) >= 0)
            else 0
        )
        if self.platform_cycle_budget <= 0:
            raise ValueError(f"missing platform observation budget for {platform}")
        self.total_cycle_budget = (self.platform_cycle_budget + self.reset_overhead_budget +
                                   self.measurement_tolerance_budget)
        self.rng = random.Random(seed)
        self.directory = out / platform / f"seed-{seed}"
        if self.directory.exists() and not resume:
            raise ValueError(f"preserving existing local-search campaign: {self.directory}")
        self.directory.mkdir(parents=True, exist_ok=resume)
        self.launched = 0
        self.attempts = 0
        self.charged_cycles = 0
        self.total_run_time = 0.0
        self.base_payload_cycles = 0
        self.reset_calibration_cycles = 0
        self.measurement_overhead_cycles = 0
        self.covered: set[str] = set()
        self.seen_candidates: dict[str, str] = {}
        # A successful launch owns its trace.  Bridge probes must consume this
        # cached artifact instead of silently starting an uncharged replay.
        self.trace_cache = SavedTraces()
        self.runtime_workloads: dict[str, WorkloadIR] = {}
        self.replay_workloads: dict[str, WorkloadIR] = {}
        self.accepted_workloads: list[WorkloadIR] = []
        self.accepted_candidates: list[tuple[WorkloadIR, dict]] = []
        self.point_frequency = Counter()
        self.parent_selections: list[dict] = []
        self.all_workloads: dict[str, WorkloadIR] = {}
        self.operator_counts = Counter()
        self.operator_launches = Counter()
        self.records: list[dict] = []
        self.parent_count = 0
        self.ledger = self.directory / "ledger.jsonl"
        validation_path = self.model_dir / "scope_validation.json" if configuration else SCOPE / "validation.json"
        validation = json.loads(validation_path.read_text())
        self.validation_status = validation.get("status")
        self.validation_digest = digest(validation)
        self.witness_gap_count = len(validation["platforms"][platform]["witness_gate"]["missing_points"])
        if resume:
            return  # Restore existing records without overwriting their provenance.
        write(self.directory / "manifest.json", {
            "status": "platform_local_development", "platform": platform, "seed": seed,
            "model_status": self.local_model.get("status"),
            "validation_status": self.validation_status,
            "validation_digest": self.validation_digest,
            "platform_witness_gaps": self.witness_gap_count,
            "model_digest": digest(self.model), "platform_model_digest": digest(self.local_model),
            "config_digest": digest(self.config),
            "evaluator_projection": "public-only",
            "candidate_generator": "persistent-ddr-relation-genotype-v2",
            "source_hashes": {name: sha(ROOT / name) for name in (
                "src/ddrctrl/search/platform_search.py", "src/ddrctrl/search/bridge.py",
                "src/ddrctrl/search/relations.py", "src/ddrctrl/search/semantics.py",
                "src/ddrctrl/scope.py", "src/ddrctrl/coverage_model.py")},
            "backend_source_identity": {
                "kind": "fresh_source_build" if self.platform == "ramulator2" and os.environ.get("DDRCTRL_RAMULATOR_BUILD_MANIFEST") else "platform_backend",
                "build_manifest": os.environ.get("DDRCTRL_RAMULATOR_BUILD_MANIFEST") if self.platform == "ramulator2" else None},
            "adaptive_search_after_warmup": True,
            "correctness_policy": "coverage reward only when scope observations are complete and independent correctness passes",
            "mapped_denominator": len(self.denominator),
            "public_denominator": len(self.public_ids),
            "public_point_ids": self.public_ids,
            "evaluation_budget": evaluations, "max_requests": max_requests,
            "effective_payload_cycle_budget_per_launch": self.platform_cycle_budget,
            "reset_calibration_overhead_budget_ck": self.reset_overhead_budget,
            "unit_conversion_rounding_tolerance_ck": self.measurement_tolerance_budget,
            "total_cycle_budget_per_launch": self.total_cycle_budget,
            "cost_units": {"search_resource": "backend launches, total charged CK, wall time",
                             "candidate_length": "request count and first/last completion CK",
                             "platform_total_cost": "simulator payload horizon plus observed reset/calibration overhead; no double charging"},
        })

    def evaluate(self, workload: WorkloadIR, candidate_id: str, *, suffix=None,
                 bridge: bool = False, budget: ExecutionBudget | None = None,
                 purpose: str = "candidate", separate_suffix: bool = False,
                 planning_source: str | None = None, executable_workload=None) -> dict:
        self.attempts += 1
        reqs = sum(len(b.requests) for b in workload.blocks)
        suffix_requests = sum(len(b.requests) for b in suffix.blocks) if isinstance(suffix, WorkloadIR) else len(suffix.requests) if suffix is not None else 0
        key = semantic_candidate_digest(workload, suffix, bridge=bridge,
                                         separate_suffix=separate_suffix, budget=budget)
        self.all_workloads[key] = workload
        base = {"candidate_id": candidate_id, "candidate_digest": key,
                "workload_ir_digest": workload.digest(), "platform": self.platform,
                "evolution_generation": int(workload.metadata.get("evolution_generation", 0)),
                "seed": self.seed, "purpose": purpose, "request_count": reqs + suffix_requests,
                "launches": 0, "new_points": [],
                "correctness": "not_run", "status": "rejected"}
        rtl_plan = None
        runtime_workload = executable_workload or workload
        if executable_workload is not None:
            approved = self.replay_workloads.get(key)
            if approved is None or executable_workload.as_dict() != approved.as_dict():
                result = {**base, "status": "illegal_or_unsupported",
                          "reason": "fresh replay requires the exact previously validated runtime workload"}
                self._record(result)
                return result
        if self.platform != "ramulator2" and suffix is not None and executable_workload is None:
            from .execution import planning_state, compile_rtl_bridge
            from .semantics import Unsupported
            suffix_block = suffix.blocks[0] if isinstance(suffix, WorkloadIR) else suffix
            try:
                if bridge and suffix_block.precondition.fields:
                    source = next((r for r in self.records if r.get("candidate_digest") == planning_source
                                   and r.get("launches") and r.get("suffix_boundary_cycle") is not None), None)
                    source_trace = self.trace_cache.get(planning_source)
                    source_workload = self.all_workloads.get(planning_source)
                    if source is None or source_trace is None or source_workload is None:
                        raise Unsupported("RTL automatic bridge requires a charged, observed context probe")
                    if semantic_candidate_digest(source_workload) != semantic_candidate_digest(workload):
                        raise Unsupported("planning trace is not the same context workload")
                    state = planning_state(source_trace, source["suffix_boundary_cycle"])
                    if budget is None:
                        raise Unsupported("bridge requires an explicit budget")
                    rtl_plan = plan(state, suffix_block.precondition, self.capability, budget,
                                    context_requests=reqs, suffix_requests=suffix_requests,
                                    protected_addresses=set().union(*(protected_request_addresses(b,self.platform) for b in (suffix.blocks if isinstance(suffix,WorkloadIR) else (suffix,)))))
                    runtime_workload = compile_rtl_bridge(workload, suffix, rtl_plan)
                else:
                    runtime_workload = replace(workload, blocks=(*workload.blocks, *(suffix.blocks if isinstance(suffix,WorkloadIR) else (suffix,))),
                        metadata={**workload.metadata, "drain_block_boundaries": True,
                            "block_boundary_waits_ck": [*workload.metadata.get("block_boundary_waits_ck",
                                [0]*(len(workload.blocks)-1)), 0,
                                *(suffix.metadata.get("block_boundary_waits_ck",[0]*(len(suffix.blocks)-1)) if isinstance(suffix,WorkloadIR) else ())]})
            except (Unsupported, ValueError) as exc:
                result = {**base, "status": "illegal_or_unsupported", "reason": str(exc)}
                self._record(result)
                return result
        if self.platform != "ramulator2":
            key = digest({"candidate": key, "runtime": semantic_candidate_digest(runtime_workload)})
            base["candidate_digest"] = key
            self.all_workloads[key] = workload
        all_blocks = (*workload.blocks, *((suffix,) if suffix is not None and not isinstance(suffix, WorkloadIR) else suffix.blocks if isinstance(suffix, WorkloadIR) else ()))
        if separate_suffix and (suffix is not None or bridge or len(workload.blocks) != 1):
            result = {**base, "status": "illegal_or_unsupported",
                      "reason": "separate suffix mode takes exactly one suffix block and no bridge"}
            self._record(result)
            return result
        base["relation_genotypes"] = [b.address_relation.as_dict() for b in all_blocks]
        base["relation_histograms"] = [histogram(b) for b in all_blocks]
        base["proposal_operator"] = workload.metadata.get("proposal_operator", "initial")
        base["parent_ids"] = workload.metadata.get("parent_ids", [])
        self.operator_counts[base["proposal_operator"]] += 1
        self.parent_count += len(base["parent_ids"])
        if reqs + suffix_requests > self.max_requests:
            result = {**base, "status": "budget_exceeded", "reason": "request budget"}
            self._record(result)
            return result
        if suffix is not None and budget is not None:
            context_cycles = sum(1 + (request.gap or 0) for block in workload.blocks for request in block.requests)
            if reqs > budget.max_context_requests or context_cycles > budget.max_context_cycles:
                result = {**base, "status": "budget_exceeded", "reason": "context request/cycle budget"}
                self._record(result)
                return result
            if reqs + suffix_requests > budget.max_total_requests:
                result = {**base, "status": "budget_exceeded", "reason": "total request budget including suffix"}
                self._record(result)
                return result
        # Re-decode all generated addresses and validate the declared relation
        # before duplicate handling. A prior legal execution must never make a
        # newly constrained or unsupported candidate appear accepted.
        try:
            initial_wait = workload.metadata.get("initial_delay_cycles", 0)
            if type(initial_wait) is not int or initial_wait < 0:
                raise ValueError("invalid initial delay")
            minimum_cycles = initial_wait + sum(1+(r.gap or 0) for b in all_blocks for r in b.requests)
            minimum_cycles += sum(runtime_workload.metadata.get("block_boundary_waits_ck", []))
            if minimum_cycles > self.platform_cycle_budget:
                raise ValueError("candidate including suffix/waits exceeds active cycle budget")
            if workload.metadata.get("address_mapping") != self.config.get("address_mapping", "ddr4-linear-v1"):
                raise ValueError("candidate address mapping differs from the platform configuration")
            for b in all_blocks:
                validate_block(b, allow_composite=True)
            combined = WorkloadIR(workload.name + "-combined", all_blocks,
                                  schema_version=workload.schema_version,
                                  metadata=workload.metadata)
            from .semantics import lower
            lower(combined, self.capability)
            if self.platform != "ramulator2":
                from .execution import rtl_boundary_schedule
                lowered_runtime = lower(runtime_workload, self.capability).compile(self.capability).workload
                runtime_boundaries = rtl_boundary_schedule(runtime_workload, reset_after=int(self.config.get("reset_after_requests", -1)),
                                      capability=self.capability)
                runtime_count = sum(len(b.requests) for b in runtime_workload.blocks)
                runtime_cycles = int(runtime_workload.metadata.get("initial_delay_cycles", 0)) + sum(
                    1+(r.gap or 0) for r in lowered_runtime.requests)
                runtime_cycles += sum(runtime_workload.metadata.get("block_boundary_waits_ck", []))
                if runtime_cycles > self.platform_cycle_budget:
                    raise ValueError("runtime including bridge/waits exceeds active cycle budget")
                if runtime_count > self.max_requests or budget is not None and runtime_count > budget.max_total_requests:
                    raise ValueError("runtime requests including bridge exceed budget")
                if self.platform == "opendram":
                    from ..opendram_backend import transaction_manifest
                    transaction_manifest(lowered_runtime.requests,
                                         int(runtime_workload.metadata.get("initial_delay_cycles", 0)),
                                         tuple(b["submitted"] for b in runtime_boundaries))
                elif int(self.config.get("reset_after_requests", -1)) >= runtime_count:
                    raise ValueError("reset requires a nonempty post-reset suffix")
                if self.platform == "vivado_xsim_mig":
                    if self.config.get("ecc_fault_injection") and (suffix is not None or bridge or separate_suffix):
                        raise ValueError("ECC supplemental execution has no command/state observations for BridgeGen")
                    from .execution import mig_reset_schedule
                    reset_positions = mig_reset_schedule(runtime_workload, int(self.config.get("reset_after_requests", -1)))
                    if len(reset_positions) > int(self.config.get("max_runtime_resets", 1)):
                        raise ValueError("reset count exceeds the declared runtime action budget")
                    from ..mig_backend import mig_address
                    from ..addressing import decode
                    for b in runtime_workload.blocks:
                        for r in b.requests:
                            mig_address(*decode(r.address))
                            bits = int(self.config.get("ui_data_width",64))
                            if (r.write_data is not None and r.write_data >= 1 << bits or
                                    r.byte_enable is not None and r.byte_enable >= 1 << (bits//8)):
                                raise ValueError("MIG payload exceeds configured UI width")
                    if self.config.get("ecc_fault_injection"):
                        self.backend.validate(runtime_workload)
            compilation = combined.compile(self.capability)
            if compilation.status != "ok":
                raise ValueError(compilation.reason or ", ".join(compilation.unsupported))
        except Exception as exc:
            result = {**base, "status": "illegal_or_unsupported",
                      "relation_validation": "failed", "reason": str(exc)}
            self._record(result)
            return result
        base["relation_validation"] = "passed"
        if self.launched >= self.limit:
            result = {**base, "status": "budget_exceeded", "reason": "true-evaluation budget"}
            self._record(result)
            return result
        if key in self.seen_candidates:
            result = {**base, "status": "duplicate", "duplicate_of": self.seen_candidates[key]}
            self._record(result)
            return result
        self.launched += 1
        self.seen_candidates[key] = candidate_id
        self.operator_launches[base["proposal_operator"]] += 1
        run_dir = self.directory / f"run-{self.launched:04d}-{key[:10]}"
        write(run_dir / "input.json", {"workload": workload.as_dict(),
              "suffix": suffix.as_dict() if suffix is not None else None,
              "bridge": bridge, "budget": budget.as_dict() if budget is not None else None,
              "separate_suffix": separate_suffix, "purpose": purpose})
        if self.platform != "ramulator2":
            write(run_dir / "executable_workload.json", runtime_workload.as_dict())
        self.runtime_workloads[key] = runtime_workload
        started = time.monotonic()
        trace = None
        prefix_trace = None
        suffix_boundary_cycle = None
        suffix_request_start = None
        bridge_plan = None
        completion_cycle = None
        try:
            if self.platform == "ramulator2":
                # Use the project's pinned native controller binding; the older
                # optional Python package is not the authoritative executor.
                from .protocol import BudgetSession
                from .semantics import Unsupported
                session = BudgetSession(self.config, max_requests=self.max_requests,
                                        max_workload_cycles=self.platform_cycle_budget)
                if suffix is not None or separate_suffix or workload.metadata.get("drain_block_boundaries"):
                    session.wait(int(workload.metadata.get("initial_delay_cycles", 0)))
                if suffix is None:
                    if separate_suffix:
                        observed_suffix = workload.blocks[0]
                        prefix_trace = session.trace()
                        suffix_boundary_cycle = session.cycle
                        suffix_request_start = len(session.requests)
                        session.block(observed_suffix)
                    elif workload.metadata.get("drain_block_boundaries"):
                        for index,block in enumerate(workload.blocks):
                            session.block(block)
                            waits=workload.metadata.get("block_boundary_waits_ck",())
                            if index<len(waits):session.wait(waits[index])
                    else:
                        session.stream(workload)
                else:
                    if separate_suffix:
                        observed_suffix = workload.blocks[0]
                        prefix_trace = session.trace()
                        suffix_boundary_cycle = session.cycle
                        suffix_request_start = len(session.requests)
                        session.block(observed_suffix)
                    else:
                        for index,block in enumerate(workload.blocks):
                            session.block(block)
                            waits=workload.metadata.get("block_boundary_waits_ck",())
                            if index<len(waits):session.wait(waits[index])
                    suffix_block = suffix.blocks[0] if isinstance(suffix, WorkloadIR) else suffix
                    if suffix is None:
                        suffix_block = None
                    elif bridge:
                        if budget is None:
                            raise ValueError("bridge evaluation requires an explicit budget")
                        from .bridge import execute_plan, plan as make_plan
                        planned = make_plan(session.snapshot(), suffix_block.precondition,
                                            session.backend.capability, budget,
                                            context_requests=len(session.requests),
                                            suffix_requests=suffix_requests,
                                            protected_addresses=set().union(*(protected_request_addresses(b,self.platform) for b in (suffix.blocks if isinstance(suffix,WorkloadIR) else (suffix,)))))
                        bridge_start_cycle = session.cycle
                        bridge_start_requests = len(session.requests)
                        session, planned = execute_plan(
                            session, planned, suffix_block.precondition, budget,
                            lambda: (_ for _ in ()).throw(Unsupported(
                                "reset requires a separately charged evaluation")))
                        bridge_plan = {**planned.as_dict(),
                                       "observed_bridge_cycles": session.cycle - bridge_start_cycle,
                                       "observed_bridge_requests": len(session.requests) - bridge_start_requests}
                        if not planned.legal:
                            raise Unsupported(planned.reason or planned.status)
                    if suffix_block is not None:
                        prefix_trace = session.trace()
                        suffix_boundary_cycle = session.cycle
                        suffix_request_start = len(session.requests)
                        waits=suffix.metadata.get("block_boundary_waits_ck",()) if isinstance(suffix,WorkloadIR) else ()
                        for index,block in enumerate(suffix.blocks if isinstance(suffix,WorkloadIR) else (suffix,)):
                            session.block(block)
                            if index<len(waits):session.wait(waits[index])
                trace, completion_cycle = session.finish()
                self.runtime_workloads[key] = session.executed_workload()
                write(run_dir / "executable_workload.json", self.runtime_workloads[key].as_dict())
                session.save(run_dir, trace)
                del session  # Release native observations before evaluation.
            else:
                backend = self.backend
                if self.platform == "opendram":
                    from ..opendram_backend import OpenDRAMBackend
                    # A single-source candidate needs only its source-0 limit;
                    # do not make unused source capacities an artificial gate.
                    backend_config = dict(self.config)
                    configured = backend_config.get("outstanding_per_source", 8)
                    source_count = 1 + max(r.source_id for b in runtime_workload.blocks for r in b.requests)
                    backend_config["outstanding_per_source"] = configured if isinstance(configured, int) else configured[:source_count]
                    backend = OpenDRAMBackend(backend_config)
                trace = backend.replay(runtime_workload, run_dir)
                completion_cycle = trace.metadata.get("workload_completion_cycle")
                if suffix is not None:
                    suffix_start=sum(len(b.requests) for b in runtime_workload.blocks)-suffix_requests
                    marker = next(m for m in trace.metadata["native_block_boundaries"] if m["submitted"]==suffix_start)
                    suffix_boundary_cycle = marker["release_cycle"]
                    suffix_request_start = marker["submitted"]
                    prefix_trace = replace(trace, events=[e for e in trace.events if e.cycle < suffix_boundary_cycle],
                                           payload_cycles=suffix_boundary_cycle)
                elif separate_suffix:
                    observed_suffix = workload.blocks[0]
                    suffix_boundary_cycle = 0
                    suffix_request_start = 0
                if rtl_plan is not None:
                    from .execution import planning_state
                    from .semantics import check_condition
                    start_marker = trace.metadata["native_block_boundaries"][len(workload.blocks)-1]
                    before = planning_state(trace, start_marker["drained_cycle"])
                    after = planning_state(trace, suffix_boundary_cycle)
                    suffix_block = suffix.blocks[0] if isinstance(suffix, WorkloadIR) else suffix
                    checked = check_condition(after, suffix_block.precondition, self.capability)
                    elapsed = suffix_boundary_cycle - start_marker["drained_cycle"]
                    bridge_plan = {**rtl_plan.as_dict(), "state_before": before.as_dict(),
                        "state_after": after.as_dict(), "state_after_verified": checked["status"] == "legal",
                        "status": checked["status"], "legal": checked["status"] == "legal",
                        "planning_source": planning_source, "bridge_cycles": elapsed,
                        "observed_bridge_cycles": elapsed,
                        "observed_bridge_requests": suffix_request_start - reqs}
                    if elapsed > budget.max_bridge_cycles:
                        bridge_plan.update(legal=False, status="budget_exceeded")
                        trace.metadata["execution_condition_status"] = "illegal"
            # Every implemented platform point contributes to search feedback.
            report = scope.evaluate(trace, self.model,
                                        evidence_directory=run_dir if self.platform == "opendram" else None)
            if trace.metadata.get("execution_condition_status") == "observation_incomplete":
                report = {**report, "evaluation_status": "incomplete",
                          "execution_observation_issue": trace.metadata.get("execution_condition_issue")}
            from ..coverage_model import correctness_failed
            correct = not correctness_failed(report)
            observation_ok = report.get("evaluation_status") == "complete"
            hits = [b["id"] for b in report["bins"] if b["id"] in self.public_ids and b["status"] == "hit"]
            public_hits = [{"id":b["id"],"status":b["status"],"count":b["count"]}
                           for b in report["bins"] if b["id"] in self.public_ids]
            observed_cycles = int(trace.payload_cycles)
            is_reset_run = self.platform == "vivado_xsim_mig" and bool(trace.metadata.get("reset_request_positions"))
            reset_cycles = max(0, observed_cycles - self.platform_cycle_budget) if is_reset_run else 0
            measurement_overhead = max(0, observed_cycles - self.platform_cycle_budget - reset_cycles)
            budget_ok = (observed_cycles <= self.total_cycle_budget and
                         reset_cycles <= self.reset_overhead_budget and
                         measurement_overhead <= self.measurement_tolerance_budget)
            execution_condition_status = trace.metadata.get("execution_condition_status", "legal")
            accepted = correct and observation_ok and budget_ok and execution_condition_status == "legal"
            sequence_budget_ok = (budget is None or (
                trace.request_count <= budget.max_total_requests and
                completion_cycle is not None and completion_cycle <= budget.max_total_cycles))
            accepted = accepted and sequence_budget_ok
            new = sorted(set(hits) - self.covered) if accepted else []
            if accepted:
                self.covered.update(hits)
                self.accepted_workloads.append(workload)
            outcome = ("accepted" if accepted else "correctness_failure" if not correct else
                       "observation_incomplete" if not observation_ok else
                       "budget_exceeded" if not sequence_budget_ok or not budget_ok else
                       "illegal_or_unsupported" if execution_condition_status != "legal" else "backend_failure")
            result = {**base, "status": outcome,
                "launches": 1, "correctness": "pass" if correct else "fail",
                "observation_status": report.get("evaluation_status"),
                "missing_evidence_ids": report.get("missing_evidence_ids", []),
                "trace_digest": trace.digest(), "payload_cycles": trace.payload_cycles,
                "observed_reset_calibration_cycles": reset_cycles,
                "measurement_rounding_cycles": measurement_overhead,
                "within_cycle_budget": budget_ok,
                "request_count": trace.request_count,
                "completion_cycles": completion_cycle,
                "wall_seconds": time.monotonic() - started,
                "point_hits": hits if accepted else [], "observed_point_hits": hits, "public_point_statuses": public_hits,
                "new_points": new,
                "family_hits": sorted({i["family"] for i in self.model["items"] if i["id"] in hits}) if accepted else [],
                "correctness_report": report.get("correctness"),
                "public_scope_evaluation": report,
                "bridge_plan": bridge_plan,
                "execution_condition_status": execution_condition_status,
                "execution_condition_issue": trace.metadata.get("execution_condition_issue"),
                "suffix_boundary_cycle": suffix_boundary_cycle,
                "suffix_request_start": suffix_request_start,
                "suffix_signature": (suffix_replay_signature(
                    trace, observed_suffix if separate_suffix else suffix,
                    suffix_boundary_cycle, suffix_request_start)
                    if (suffix is not None or separate_suffix) and suffix_boundary_cycle is not None and suffix_request_start is not None else None),
                "suffix_served": (all(len(item) == 7 for item in suffix_replay_signature(
                    trace, observed_suffix if separate_suffix else suffix,
                    suffix_boundary_cycle, suffix_request_start))
                    if (suffix is not None or separate_suffix) and suffix_boundary_cycle is not None and suffix_request_start is not None else None)}
            if (suffix is not None or separate_suffix) and prefix_trace is not None:
                prefix_report = scope.evaluate(prefix_trace, self.model)
                before_hits = {item["id"] for item in prefix_report["bins"]
                               if item["id"] in self.public_ids and item["status"] == "hit"}
                result["suffix_new_public_points"] = sorted(set(hits) - before_hits)
                result["prefix_observation_status"] = prefix_report.get("evaluation_status")
            if accepted:
                self.accepted_candidates.append((workload, result))
                self.point_frequency.update(hits)
        except Exception as exc:
            from ..mig_ecc_backend import ECCVerificationError
            verification_failed = isinstance(exc, ECCVerificationError)
            result = {**base, "status": "timeout" if isinstance(exc, (TimeoutError, __import__("subprocess").TimeoutExpired)) else "backend_failure", "launches": 1,
                      "correctness": "fail" if verification_failed else "not_evaluable", "reason": repr(exc),
                      "wall_seconds": time.monotonic() - started}
            if verification_failed:
                result["status"] = "correctness_failure"
        if trace is not None:
            self.trace_cache.store(key, trace, run_dir / "platform_trace.jsonl")
        if result.get("launches"):
            elapsed = result.get("wall_seconds", 0.0)
            self.total_run_time += elapsed
            total_cycles = int(result.get("payload_cycles", self.total_cycle_budget))
            result["charge_basis"] = ("observed_total_payload_ck" if "payload_cycles" in result
                                      else "reserved_total_window_trace_unavailable")
            # MIG trace payload_cycles spans the whole native run, including reset
            # and recalibration. Attribute only cycles beyond the predeclared active
            # horizon to reset overhead; never clamp observed cost to the budget.
            base_cycles = min(total_cycles, self.platform_cycle_budget)
            is_reset_run = self.platform == "vivado_xsim_mig" and bool(any(b.metadata.get("reset_after_requests") for b in runtime_workload.blocks) or int(self.config.get("reset_after_requests", -1)) >= 0)
            reset_cycles = max(0, total_cycles - self.platform_cycle_budget) if is_reset_run else 0
            measurement_overhead = max(0, total_cycles - self.platform_cycle_budget - reset_cycles)
            within_budget = (base_cycles <= self.platform_cycle_budget and
                             reset_cycles <= self.reset_overhead_budget and
                             measurement_overhead <= self.measurement_tolerance_budget and
                             total_cycles <= self.total_cycle_budget)
            self.base_payload_cycles += base_cycles
            self.reset_calibration_cycles += reset_cycles
            self.measurement_overhead_cycles += measurement_overhead
            self.charged_cycles += total_cycles
            result["charged_cycles"] = total_cycles
            result["base_payload_cycles"] = base_cycles
            result["reset_calibration_cycles"] = reset_cycles
            result["measurement_rounding_cycles"] = measurement_overhead
            result["within_cycle_budget"] = result.get("within_cycle_budget", within_budget)
            result["resource_wall_seconds"] = elapsed
            result["candidate_completion_cycles"] = result.get("completion_cycles")
            result["candidate_length_requests"] = result.get("request_count", reqs)
        result["llm_call"] = workload.metadata.get("llm")
        self._record(result)
        return result

    def _record(self, record: dict) -> None:
        if "candidate_digest" in record:
            record.setdefault("cumulative_public_coverage", len(self.covered))
        self.records.append(record)
        with self.ledger.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")

    def summary(self, records: list[dict], *, output_name="summary.json") -> dict:
        family_coverage = Counter()
        for record in records:
            family_coverage.update(record.get("family_hits", []))
        statuses = Counter(r["status"] for r in records)
        completed = (self.launched == self.limit and statuses.get("backend_failure", 0) == 0
                     and statuses.get("candidate_execution_failure", 0) == 0)
        summary = {"status": "completed" if completed else "incomplete",
                   "platform": self.platform, "seed": self.seed, "launched": self.launched,
                   "budget": self.limit, "attempts": self.attempts,
                   "public_coverage": len(self.covered),
                   "public_denominator": len(self.public_ids),
                   "mapped_denominator": len(self.denominator),
                   "family_observations": dict(family_coverage),
                   "statuses": dict(statuses),
                   "charged_payload_cycles": self.base_payload_cycles,
                   "reset_calibration_overhead_cycles": self.reset_calibration_cycles,
                   "measurement_rounding_cycles": self.measurement_overhead_cycles,
                   "total_charged_cycles": self.charged_cycles,
                   "resource_wall_seconds": self.total_run_time,
                   "candidate_completion_cycles": [r.get("completion_cycles") for r in records if r.get("launches")],
                   "candidate_request_counts": [r.get("candidate_length_requests", r.get("request_count")) for r in records if r.get("launches")],
                   "proposal_operators": dict(self.operator_counts),
                   "proposal_operator_true_launches": dict(self.operator_launches),
                   "parent_links": self.parent_count,
                   "duplicate_candidates": statuses.get("duplicate", 0),
                   "illegal_or_unsupported_candidates": statuses.get("illegal_or_unsupported", 0),
                   "relation_validation": {
                       "passed": sum(r.get("relation_validation") == "passed" for r in records),
                       "failed": sum(r.get("relation_validation") == "failed" for r in records)},
                   "coverage_curve": [{"attempt": i + 1,
                                       "candidate_digest": r.get("candidate_digest"),
                                       "workload_ir_digest": r.get("workload_ir_digest"),
                                       "status": r["status"],
                                       "launched": bool(r.get("launches")),
                                       "public_coverage": r.get("cumulative_public_coverage", 0),
                                       "new_points": r.get("new_points", []),
                                       "family_hits": r.get("family_hits", []),
                                       "proposal_operator": r.get("proposal_operator"),
                                       "parent_ids": r.get("parent_ids", []),
                                       "evolution_generation": r.get("evolution_generation", 0),
                                       "trace_digest": r.get("trace_digest"),
                                       "correctness": r.get("correctness"),
                                       "charged_cycles": r.get("charged_cycles", 0),
                                       "wall_seconds": r.get("wall_seconds", 0)}
                                      for i, r in enumerate(records)],
                   "parent_selection_events": list(self.parent_selections),
                   "correctness_failures": sum(r.get("correctness") == "fail" for r in records),
                   "observation_incomplete": sum(r.get("status") == "observation_incomplete" for r in records),
                   "backend_failures": sum(r.get("status") in {"backend_failure", "candidate_execution_failure"} for r in records)}
        write(self.directory / output_name, summary)
        return summary


def run_development_comparison(platform: str, seed: int, out: Path, evaluations: int,
                               max_requests: int) -> dict:
    """Run R0--R3 through one search/evaluation policy and shared primitive seeds."""
    if evaluations < 2:
        raise ValueError("comparison requires one shared input and at least one adaptive evaluation")
    root = out / platform / f"seed-{seed}"
    root.mkdir(parents=True, exist_ok=False)
    from .search import Search, PROTOCOL, DEVELOPMENT_ROUTES
    common_count=min(4,evaluations-1)
    protocol=json.loads(PROTOCOL.read_text())
    protocol["search"].update(true_evaluations=evaluations,initial_candidates=common_count,max_requests=max_requests)
    protocol["development_routes"]={"R0":"primitive random generation after common initialization",
        "R1":"group evolution without LLM", "R2":"R1 plus LLM generation",
        "R3":"R2 plus execution-based revision"}
    protocol["development_composition"]="bridge and event-window fragment composition disabled in all routes"
    protocol_path=root/"protocol.json"
    write(protocol_path,protocol)
    methods={};common_digests=None
    for route in DEVELOPMENT_ROUTES:
        result=Search(route,seed,root,evaluations,protocol_path,initial_count=common_count,
            evaluator_factory=platform_evaluator_factory(platform)).run()
        initial=result["actual_initial_candidate_digests"]
        if common_digests is None:common_digests=initial
        if initial!=common_digests:
            raise ValueError("development routes executed different common initial programs")
        methods[route]=result
    result = {
        "status": "development_comparison_complete" if all(
            method.get("status") == "completed" for method in methods.values()) else "development_comparison_incomplete",
        "platform": platform, "seed": seed, "evaluations_each": evaluations,
        "max_requests_per_candidate": max_requests, "common_initial_count": common_count,
        "common_initial_candidate_digests": common_digests,
        "adaptive_evaluation_budget_each": evaluations - common_count,
        "methods": methods,
        "cost_accounting": "LLM calls and platform execution costs are recorded separately"}
    write(root / "comparison.json", result)
    return result


class PlatformSearchEvaluator:
    """Use the shared search/peers with platform-local execution and accounting.

    The shared replay index contains only workloads from real accepted launches;
    replay executes those exact requests/waits, without a free planning probe.
    """
    def __init__(self, method, seed, out, *, platform, replay_index, limit=None,
                 phase="search", protocol_path=None, scope_freeze=None, resume=False):
        from .search import PROTOCOL
        from ..timing_profiles import rtl_timing_profile
        self.protocol_path = Path(protocol_path or PROTOCOL)
        self.protocol = json.loads(self.protocol_path.read_text())
        if self.protocol.get("status") == "frozen_formal":
            raise ValueError("platform search requires a verified platform-specific formal protocol")
        self.platform, self.method, self.seed = platform, method, seed
        self.phase, self.replay_index = phase, replay_index
        self.limit = int(limit or self.protocol["search"]["true_evaluations"])
        self.max_requests = int(self.protocol["search"]["max_requests"])
        self.local = LocalSearchEvaluator(platform, seed, Path(out)/phase/method,
                                          evaluations=self.limit, max_requests=self.max_requests, resume=resume,
                                          configuration=self.protocol.get("platform_configuration",{}).get(platform))
        self.model, self.config = self.local.model, self.local.config
        self.directory, self.capability = self.local.directory, self.local.capability
        self.horizon = self.local.platform_cycle_budget
        self.cost_window = self.local.total_cycle_budget
        if platform == "ramulator2":
            from ..ramulator_backend import RamulatorBackend
            self.timing = RamulatorBackend(self.config).timings
            self.bank_count = 16
            profile = {"timing": self.timing, "geometry": {"banks": self.bank_count}}
        else:
            profile = rtl_timing_profile(platform)
            self.timing = profile["timing"]
            g = profile["geometry"]
            self.bank_count = g["bank_groups"]*g["banks_per_group"]
        self.minimum_context_requests = max(1, int(self.config.get("reset_after_requests", -1))+1)
        self.freeze_hash = digest({"public_model": self.model, "config": self.config,
                                   "timing_profile": profile})
        self.started = time.monotonic()
        self.records, self.cache = [], {}
        (self.directory/"shared_search_ledger.jsonl").touch()
        self.planning_source = None
        if resume:
            return
        write(self.directory/"shared_search_manifest.json", {
            "status": "development_not_formal_comparison", "platform": platform,
            "method": method, "phase": phase, "protocol": self.protocol,
            "protocol_hash": sha(self.protocol_path), "evaluation_identity": self.freeze_hash,
            "source_hashes": {p.relative_to(ROOT).as_posix(): sha(p)
                for p in sorted((ROOT/"src/ddrctrl").rglob("*.py"))},
            "bridge_boundary": "real drained boundaries; OpenDRAM supports source streams and INCR beats with block-relative arrivals; reset precedes first boundary",
            "charge_rule": "Ramulator fixed observation; OpenDRAM post-calibration payload CK; MIG observed CK including reset/recalibration; launch failure without trace reserves the total window; static rejection/duplicate zero"})

    @property
    def invocations(self):
        return self.local.launched

    def set_planning_source(self, key):
        self.planning_source = key

    def trace_for(self, key):
        return self.local.trace_cache.get(key)

    def execution_input_key(self, individual):
        """Compare driver inputs using the same lowering as RTL execution."""
        if individual.suffix is not None or individual.bridge:
            return None
        workload=WorkloadIR("input-identity",individual.blocks,metadata={
            "drain_block_boundaries":individual.mode=="blocks",
            "initial_delay_cycles":individual.initial_wait,
            "block_boundary_waits_ck":list(individual.boundary_waits or (0,)*(len(individual.blocks)-1))})
        if self.platform not in {"opendram","vivado_xsim_mig"}:
            return semantic_candidate_digest(workload)
        from .execution import rtl_boundary_schedule, mig_reset_schedule, mig_maintenance_schedule
        boundaries=rtl_boundary_schedule(workload,capability=self.capability)
        from .semantics import lower
        compilation=lower(workload,self.capability).compile(self.capability)
        if compilation.status!="ok":raise ValueError(compilation.reason)
        req=compilation.workload.requests
        if self.platform=="opendram":
            from ..opendram_backend import transaction_manifest
            manifest=transaction_manifest(req,individual.initial_wait,[b["submitted"] for b in boundaries])[0]
            initial=0 # OpenDRAM includes the first origin in arrival_ui.
        elif self.config.get("interface")=="axi4":
            from ..mig_backend import mig_axi_manifest
            manifest=mig_axi_manifest(req,workload,boundaries,self.config)
            initial=(individual.initial_wait+3)//4
        else:
            return semantic_candidate_digest(workload)
        labels={r.label:i for i,r in enumerate(req)}
        return digest({"manifest":manifest,"initial_ui":initial,
            "boundaries":[{k:v for k,v in b.items() if k not in {"requested_wait_ck","not_before_ck"}} for b in boundaries],
            "dependency_mode":any(r.dependencies or r.arrival_cycle is not None for r in req),
            "dependencies":[sorted((labels[label],event) for label,event in r.dependencies) for r in req],
            "resets":mig_reset_schedule(workload,self.config.get("reset_after_requests",-1)),
            "maintenance":mig_maintenance_schedule(workload)})

    def run(self, individual, purpose="candidate"):
        from .search import correctness_flags
        from .protocol import BudgetExceeded
        workload = WorkloadIR("shared-search", individual.blocks, metadata={
            "address_mapping": self.config.get("address_mapping", "ddr4-linear-v1"),
            "drain_block_boundaries": individual.mode == "blocks",
            "initial_delay_cycles": individual.initial_wait,
            "block_boundary_waits_ck": list(individual.boundary_waits or (0,)*(len(individual.blocks)-1)),
            "proposal_operator": individual.operator, "parent_ids": list(individual.parent_ids)})
        candidate_key = semantic_candidate_digest(workload, individual.suffix,
            bridge=individual.bridge, budget=individual.budget)
        asset = self.replay_index.get(candidate_key) if self.phase == "final_suite" else None
        if self.phase == "final_suite" and asset is None:
            raise ValueError("selected replay has no validated search execution")
        if self.invocations >= self.limit:
            raise BudgetExceeded("shared platform launch budget exhausted")
        if asset is not None:
            self.local.replay_workloads[candidate_key] = asset["workload"]
        raw = self.local.evaluate(workload, f"{self.method}-{len(self.records):04d}",
            suffix=individual.suffix, bridge=individual.bridge, budget=individual.budget,
            purpose=purpose, planning_source=self.planning_source,
            executable_workload=asset["workload"] if asset else None)
        self.planning_source = None
        key = raw["candidate_digest"]
        trace = self.local.trace_cache.get(key)
        launched = raw.get("launches", 0)
        report = raw.get("public_scope_evaluation")
        r = {**raw, "method": self.method, "run_id": f"run-{self.invocations:04d}-{key[:10]}",
            "new_true_evaluations": launched, "true_evaluations": launched,
            "charged_cycles": raw.get("charged_cycles", 0),
            "standalone_replay_cycles": raw.get("charged_cycles", self.cost_window),
            "reward_eligible": raw["status"] == "accepted" and bool(launched),
            "scope_evaluation": report, "correctness_flags": correctness_flags(report, trace),
            "point_hits": [{"point_id": b["id"], "hit": b["status"] == "hit",
                "count": b["count"], "status": b["status"]}
                for b in raw.get("public_point_statuses", [])]}
        self.records.append(r)
        with (self.directory/"shared_search_ledger.jsonl").open("a") as stream:
            stream.write(json.dumps(r, sort_keys=True)+"\n")
        if raw["status"] == "duplicate" and key in self.cache:
            original, _ = self.cache[key]
            return {**original, "new_true_evaluations": 0, "reward_eligible": False}, trace
        if launched:
            self.cache[key] = (r, None)
            if r["status"] == "accepted":
                self.replay_index[candidate_key] = {"workload": self.local.runtime_workloads[key]}
        write(self.directory/r["run_id"]/"shared_result.json", r)
        return r, trace

    def summary(self):
        from .search import correctness_flags
        return {**self.local.summary(self.local.records, output_name="local_summary.json"),
            "true_evaluations": self.invocations, "charged_cycles": self.local.charged_cycles,
            "duplicates": sum(r["status"] == "duplicate" for r in self.records),
            "wall_seconds": time.monotonic()-self.started,
            "request_count": sum(r.get("request_count",0) for r in self.records if r.get("new_true_evaluations")),
            "completion_cycles_sum": sum(r.get("completion_cycles") or 0 for r in self.records if r.get("new_true_evaluations")),
            "correctness": {k:sum(r.get("correctness_flags",{}).get(k,0) for r in self.records
                if r.get("new_true_evaluations")) for k in correctness_flags(None)},
            "static_rejections": sum(not r.get("new_true_evaluations") and r["status"] != "duplicate" for r in self.records)}


def platform_evaluator_factory(platform, *, resume_direct=False):
    replay_index = {}
    def create(method, seed, out, **kwargs):
        return PlatformSearchEvaluator(method, seed, out, platform=platform,
                                   replay_index=replay_index,
                                   resume=resume_direct and method=="LLMDirect" and kwargs.get("phase", "search")=="search",
                                   **kwargs)
    return create


def reproduce_failure(platform, seed, out, input_path, *, evaluations=1, minimize=False):
    """Fresh execution, followed by bounded dependency-safe delta debugging."""
    from .mo_search import Individual
    from .search import evolution_block
    from .request_features import delete_requests, dependency_groups
    raw = json.loads(Path(input_path).read_text())
    raw = raw.get("input", raw)
    workload = WorkloadIR.from_dict(raw.get("workload", {
        "name": "failure-reproduction", "blocks": raw.get("blocks", [])}))
    suffix = raw.get("suffix")
    if suffix is not None:
        suffix = WorkloadIR.from_dict(suffix if "blocks" in suffix else {"name": "suffix", "blocks": [suffix]}).blocks[0]
    individual = Individual(workload.blocks,
        mode=raw.get("mode", "blocks" if workload.metadata.get("drain_block_boundaries") else "stream"),
        initial_wait=raw.get("initial_wait", workload.metadata.get("initial_delay_cycles", 0)),
        suffix=suffix, bridge=raw.get("bridge", False),
        budget=ExecutionBudget(**raw["budget"]) if raw.get("budget") else None,
        operator="failure_reproduction")
    evaluator = PlatformSearchEvaluator("failure_reproduction", seed, out, platform=platform,
                                    replay_index={}, limit=evaluations)
    original, _ = evaluator.run(individual, "failure_reproduction")
    def signature(record):
        checks = (record.get("scope_evaluation") or {}).get("correctness", {})
        return sorted(k for k, v in checks.items() if isinstance(v, dict) and
                      (v.get("status") == "fail" or v.get("violations")))
    expected = signature(original)
    best, best_record = individual, original
    trials = []
    if minimize and original["status"] == "correctness_failure":
        material = evolution_block(individual, evaluator.local.runtime_workloads.get(original["candidate_digest"]))
        granularity = 2
        while evaluator.invocations < evaluations and len(material.requests) > evaluator.minimum_context_requests:
            groups = dependency_groups(material)
            cuts = [i for i in range(len(material.requests)+1) if not any(g[0] < i <= g[-1] for g in groups)]
            units = len(cuts)-1
            changed = False
            for part in range(min(granularity, units)):
                start, stop = cuts[part*units//granularity], cuts[min(units, (part+1)*units//granularity)]
                if stop <= start or len(material.requests)-(stop-start) < evaluator.minimum_context_requests:
                    continue
                shorter = delete_requests(material, start, stop)
                trial = Individual((shorter,), mode="stream", initial_wait=individual.initial_wait,
                    parent_ids=(best_record["candidate_digest"],), operator="failure_reduction")
                record, _ = evaluator.run(trial, "failure_reduction")
                keeps_failure = record["status"] == "correctness_failure" and signature(record) == expected
                trials.append({"candidate_digest": record["candidate_digest"], "status": record["status"],
                    "request_count": len(shorter.requests), "retains_failure": keeps_failure})
                if keeps_failure:
                    material, best, best_record = shorter, trial, record
                    granularity = max(2, granularity-1)
                    changed = True
                    break
                if evaluator.invocations >= evaluations:
                    break
            if not changed:
                if granularity >= units:
                    break
                granularity = min(units, granularity*2)
    reduced_input = {"blocks": [b.as_dict() for b in best.blocks], "mode": best.mode,
        "initial_wait": best.initial_wait, "suffix": best.suffix.as_dict() if best.suffix else None,
        "bridge": best.bridge, "budget": best.budget.as_dict() if best.budget else None}
    write(evaluator.directory/"reproduced_input.json", reduced_input)
    result = {"status": "reproduced" if original["status"] == "correctness_failure" else original["status"],
        "failure_classes": expected, "original": original, "retained": best_record, "reductions": trials,
        "accounting": evaluator.summary()}
    write(evaluator.directory/"failure_reproduction.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=PLATFORMS, required=True)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--evaluations", type=int, default=4)
    parser.add_argument("--max-requests", type=int, default=64)
    parser.add_argument("--out", type=Path, default=ROOT / "experiments/comparison/platform_search")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--shared-search", action="store_true",
                      help="run shared request-program search or a comparison baseline")
    mode.add_argument("--development-comparison", action="store_true",
                      help="compare R0/R1/R2/R3 with shared primitive initialization")
    mode.add_argument("--reproduce-failure", type=Path,
                      help="execute a saved run input.json and check the failure")
    parser.add_argument("--llm", action="store_true",
                        help="enable LLM construction and revision in shared search")
    parser.add_argument("--minimize-failure", action="store_true",
                        help="reduce a reproduced failure within --evaluations")
    parser.add_argument("--variant", default="full")
    parser.add_argument("--protocol", type=Path)
    parser.add_argument("--initial-count", type=int, default=4)
    parser.add_argument("--initial-pool", type=Path, help="execute a saved initial_pool.json instead of drawing new initial programs")
    args = parser.parse_args()
    if args.evaluations < 1 or args.max_requests < 1:
        parser.error("budgets must be positive")
    if args.reproduce_failure:
        result = reproduce_failure(args.platform, args.seed, args.out, args.reproduce_failure,
            evaluations=args.evaluations, minimize=args.minimize_failure)
        print(json.dumps(result))
        return 0 if result["status"] == "reproduced" else 2
    if args.minimize_failure:
        parser.error("--minimize-failure requires --reproduce-failure")
    if args.shared_search:
        from .search import Search, VARIANTS, BASELINES, DEVELOPMENT_ROUTES
        if args.variant not in (*VARIANTS,*BASELINES,*DEVELOPMENT_ROUTES):parser.error("unknown shared search variant")
        if args.llm:os.environ["DDRCTRL_LLM"]="1"
        result=Search(args.variant,args.seed,args.out,args.evaluations,args.protocol,
            initial_count=args.initial_count,evaluator_factory=platform_evaluator_factory(args.platform),
            initial_pool_path=args.initial_pool).run()
        print(json.dumps(result))
        return 0 if result["status"]=="completed" else 2
    if args.initial_pool:
        parser.error("--initial-pool requires --shared-search")
    result = run_development_comparison(args.platform, args.seed, args.out,
                                       args.evaluations, args.max_requests)
    print(json.dumps(result))
    return 0 if result["status"] == "development_comparison_complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())

