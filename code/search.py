"""Shared request-program search, diverse archive and optional ablations."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from itertools import groupby
import json
import math
import os
from pathlib import Path
import time

from .. import scope
from ..addressing import encode, decode
from ..backends import ramulator2_capability
from ..contracts import Precondition, PointHit
from ..ir import AddressRelation, RequestSpec, SemanticBlock, WorkloadIR
from ..points import CAS_COMMANDS, _command_events, _facts
from .baselines import initial_pool, draw, mutate, CoverageCorpus, MABScheduler, GeneticPopulation, stream_rng
from .bridge import ExecutionBudget, plan, execute_plan, protected_request_addresses
from .mo_search import Individual, epsilon_dominates, crowding_distances
from .protocol import ROOT, BudgetSession, BudgetExceeded, static_check, canonical_block, digest, sha, write, select_search_suite
from .semantics import Unsupported, IllegalCondition
from .request_features import direction, schema as feature_schema

OUT = ROOT / "benchmark"
PROTOCOL = ROOT / "configs/search.json"
FORMAL_PROTOCOL = ROOT / "configs/formal.json"
VARIANTS = ("full", "no_entry_preparation", "no_mo", "no_contraction", "no_llm")
DEVELOPMENT_ROUTES = ("R0", "R1", "R2", "R3")
BASELINES = ("ConcreteRandom", "CoverageGuided", "MABFuzzStyleDDR", "HSchedulerStyleDDR",
             "Spec2CovStyleDDR", "VerilogReaderStyleDDR", "MCXplore", "LLMDirect", "LLMFeedback", "NSGAII", "SingleObjectiveGA")
GENERIC_BASELINES = {"CoverageGuided", "LLMDirect", "LLMFeedback", "NSGAII", "SingleObjectiveGA"}


def native_initial_count(method, configured_count, mab_arm_count=0):
    """Return only initialization attributable to the selected method."""
    if method == "MABFuzzStyleDDR":
        return min(configured_count, mab_arm_count)
    if method in {"Spec2CovStyleDDR", "VerilogReaderStyleDDR", "MCXplore", "LLMDirect", "LLMFeedback"}:
        return 0
    return configured_count


OPERATORS = ("relation", "relation_mutation", "crossover", "bridge", "contraction", "shrink", "concrete_mutation", "llm_proposal", "llm_evolution")


def block(requests, name="v5", pre=None):
    return SemanticBlock(name, "v5_relation_program", tuple(requests),
                         address_relation=AddressRelation("concrete"), precondition=pre or Precondition())


def transition_tokens(trace, *, witnesses=None, occurrences=None):
    """Relation/state transitions with pending interface transactions.

    Interface completion does not imply controller-internal queue completion;
    command service remains independently observed on the bus.
    """
    if trace is None:return set()
    opened={};last=None;tokens=set();mode=None;pending={};native={}
    geometry=trace.metadata.get("geometry",{})
    banks_per_group=geometry.get("banks_per_group",4)
    last_request=None;queue_requests=set();queue_index=None;service_index=None
    def emit(token, request_ids=(), event_indices=None):
        tokens.add(token)
        ids={i for i in request_ids if type(i) is int}
        if witnesses is not None and ids and (token not in witnesses or len(ids)<len(witnesses[token])):
            witnesses[token]=ids
        if occurrences is not None:
            indices=[i for i in (event_indices or (event_index,)) if i is not None]
            occurrences.setdefault(token,[]).append({
                "event_indices":indices,"request_ids":sorted(ids),
                "window_ck":[trace.events[indices[0]].cycle,trace.events[indices[-1]].cycle]})
    def interaction():
        reads=any(p.get("op")=="READ" for p in pending.values())
        writes=[p for p in pending.values() if p.get("op")=="WRITE"]
        partial=any(any(mask!=(1<<p.get("beat_bytes",trace.metadata.get("interface_beat_bytes",64)))-1
            for mask in p.get("beat_byte_enable",[])) for p in writes)
        level=native.get("read_reservations",0);capacity=native.get("read_capacity",1)
        occupancy="empty" if not level else "full" if level>=capacity else "partial"
        return (f"rw{int(reads and bool(writes))}:masked{int(partial)}:readbuf-{occupancy}"
            f":fill{int(native.get('converter_fill',False))}:rmwwait{int(native.get('rmw_wait',False))}"
            f":stall-{','.join(native.get('stalled_channels',[])) or 'none'}")
    for event_index,e in enumerate(trace.events):
        p=e.payload
        if p.get("kind")=="reset_recovered":
            emit("reset:recovered",pending)
            opened.clear();last=None;last_request=None;pending.clear();mode=None;native={};queue_requests=set()
            queue_index=None;service_index=None
            continue
        if e.kind=="request":pending[p["request_id"]]=p
        elif (e.kind=="completed" or
              e.kind=="rtl_event" and p.get("kind")=="write_interface_completed"):
            pending.pop(p["request_id"],None)
        elif e.kind=="rtl_event" and p.get("kind")=="native_state":
            native=p
            emit("interaction:"+interaction(),pending)
        elif e.kind=="rtl_event" and p.get("kind")=="multiport_contention":
            directions=p["directions"]
            emit("multiport:same-bank:"+("same-row" if p["same_row"] else "different-row")+
                ":"+directions[0]+">"+directions[1],pending)
        elif e.kind=="queue":
            cell=(min(4,p["read_len"]//2),min(4,p["write_len"]//2),p.get("write_mode"))
            if mode is not None:emit("queue:"+str(mode)+">"+str(cell),set(pending)|queue_requests,(queue_index,event_index))
            mode=cell
            queue_index=event_index
            queue_requests=set(pending)
        elif e.kind in CAS_COMMANDS:
            bank=p["bank"];row=p["row"];direction="R" if e.kind.startswith("RD") else "W"
            if last is not None:
                pb,pr,pd=last
                relation="same_row" if (pb,pr)==(bank,row) else "conflict" if pb==bank else "same_bg" if pb//banks_per_group==bank//banks_per_group else "diff_bg"
                emit(f"service:{pd}>{direction}:{relation}:open{min(4,len(opened))}:pending{min(4,len(pending)//4)}",
                    {last_request,p.get("request_id"),*pending},(service_index,event_index))
            last=(bank,row,direction)
            service_index=event_index
            last_request=p.get("request_id")
            if native:emit(f"service-{direction}:"+interaction(),{last_request,*pending})
        elif e.kind=="ACT":opened[p["bank"]]=p["row"]
        elif e.kind=="PRE":
            if p.get("a10"):opened.clear()
            else:opened.pop(p["bank"],None)
        elif e.kind in {"REF","PREA"}:
            emit(f"{e.kind}:open{min(4,len(opened))}:pending{min(4,len(pending)//4)}:mode{mode}",{last_request,*pending});opened.clear()
            if native:emit(e.kind+":"+interaction(),pending)
    return tokens


def fragment_overlap(trace, block):
    """Measure accepted-but-uncompleted traffic from both crossover parents."""
    sides={i:0 if r.label.startswith("p0-") else 1 for i,r in enumerate(block.requests)
        if r.label.startswith(("p0-","p1-"))}
    pending=[set(),set()];start=None;duration=0;peak=0
    for e in trace.events if trace is not None else ():
        rid=e.payload.get("request_id")
        if rid not in sides:continue
        if e.kind=="request":pending[sides[rid]].add(rid)
        elif e.kind=="completed" or e.kind=="rtl_event" and e.payload.get("kind")=="write_interface_completed":
            pending[sides[rid]].discard(rid)
        both=all(pending)
        if both and start is None:start=e.cycle
        elif not both and start is not None:duration+=e.cycle-start;start=None
        peak=max(peak,min(map(len,pending)))
    if start is not None:duration+=max(0,trace.payload_cycles-start)
    return {"overlap_ck":duration,"peak_minimum_pending_per_parent":peak}


def request_plan_clock(trace):
    """Convert observed CK to the driver's schedule without changing the trace."""
    if trace is None or trace.backend_id!="vivado_xsim_mig":return int
    # plan_cycle is cumulative UI time. Each recovery supersedes the last offset.
    recoveries=[(e.cycle,e.cycle-4*e.payload["plan_cycle"]) for e in trace.events
                if e.payload.get("kind")=="reset_recovered" and type(e.payload.get("plan_cycle")) is int]
    if not recoveries:return int
    def plan_ck(cycle):
        for recovered,offset in reversed(recoveries):
            if cycle>=recovered:return cycle-offset
        return cycle
    return plan_ck


def execution_evidence(trace, block, limit=160, *, plan_ck=int):
    if trace is None:return []
    labels={i:r.label for i,r in enumerate(block.requests)}
    selected=[e for e in trace.events if e.kind in {"request","completed","read_beat","ACT","PRE","RD","WR","RDA","WRA","REF","backpressure"}
        or e.kind=="rtl_event" and e.payload.get("kind")=="write_interface_completed"]
    step=max(1,(len(selected)+limit-1)//limit)
    return [{"cycle":plan_ck(e.cycle),"kind":e.kind,"request_label":labels.get(e.payload.get("request_id")),
        "payload":{k:v for k,v in e.payload.items() if k in {"request_id","bank","row","col","op","checked","match","check_reason","beat_index","source_id","transaction_id","kind"}}}
        for e in selected[::step][:limit]]


def execution_feedback(trace, block, record=None, *, include_lifecycle=False):
    """Facts for diagnosis, independent of coverage and without utility thresholds."""
    record=record or {}
    labels={i:r.label for i,r in enumerate(block.requests)}
    reads={i:r for i,r in enumerate(block.requests) if r.op=="READ"}
    outcomes={i:{"label":r.label,"checked_beats":0,"unchecked_beats":0,"unchecked_reasons":Counter()}
              for i,r in reads.items()}
    pending=set();peak=0;refresh=[];completed=set();last_completion=None
    accepted=[];accepted_by_id={};completed_by_id={};service_by_id={};intervals=[];active_start=None;services=[];direction_changes=0;resource_changes=Counter()
    previous_service=None;queue=None
    plan_ck=request_plan_clock(trace)
    for e in trace.events if trace is not None else ():
        cycle=plan_ck(e.cycle)
        p=e.payload;rid=p.get("request_id")
        if e.kind=="request":
            if not pending:active_start=cycle
            accepted.append(cycle)
            accepted_by_id[rid]=cycle
            pending.add(rid);peak=max(peak,len(pending))
        elif e.kind=="completed" or e.kind=="rtl_event" and p.get("kind")=="write_interface_completed":
            pending.discard(rid);completed.add(rid);last_completion=cycle
            completed_by_id[rid]=cycle
            if not pending and active_start is not None:
                intervals.append({"start_ck":active_start,"end_ck":cycle,"completed":True});active_start=None
        elif e.kind=="queue":
            queue={k:p[k] for k in ("read_len","write_len","read_max","write_max","write_mode") if k in p}
            queue["cycle"]=cycle
        if e.kind in CAS_COMMANDS:
            if rid is not None:service_by_id.setdefault(rid,[]).append(cycle)
            item={"cycle":cycle,"kind":e.kind,"request_label":labels.get(rid),
                **{k:p[k] for k in ("rank","bank","row","col") if k in p}}
            if previous_service:
                a=previous_service;b=item
                relation=("same_row" if (a.get("rank",0),a.get("bank"),a.get("row"))==(b.get("rank",0),b.get("bank"),b.get("row"))
                    else "same_bank_different_row" if (a.get("rank",0),a.get("bank"))==(b.get("rank",0),b.get("bank")) else "different_bank")
                resource_changes[relation]+=1
                direction_changes+=a["kind"].startswith("RD")!=b["kind"].startswith("RD")
            previous_service=item;services.append(item)
        if e.kind=="REF":
            refresh.append({"cycle":cycle,"pending_count":len(pending),
                "pending_labels":[labels.get(i,str(i)) for i in sorted(pending)[:12]],
                "queue_observation":dict(queue) if queue is not None else None})
        if e.kind in {"completed","read_beat"} and rid in outcomes:
            item=outcomes[rid]
            if p.get("checked")==1:
                item["checked_beats"]+=1
                for write in p.get("write_dependencies",[]):
                    label=labels.get(write.get("request_id"))
                    if label is not None:
                        item.setdefault("initializing_writes",set()).add(label)
            else:
                item["unchecked_beats"]+=1
                item["unchecked_reasons"][p.get("check_reason","data check unavailable in trace")]+=1
    if active_start is not None:
        intervals.append({"start_ck":active_start,"end_ck":None,"completed":False})
    accepted.sort()
    timing=trace.metadata.get("timing",{}) if trace is not None else {}
    previous_ref=None
    for window in refresh:
        cycle=window["cycle"]
        before=[x for x in intervals if x["end_ck"] is not None and x["end_ck"]<=cycle]
        after=[x for x in intervals if x["start_ck"]>=cycle]
        last=max((x["end_ck"] for x in before),default=None)
        following=min((x["start_ck"] for x in after),default=None)
        relation=("pending_at_event" if window["pending_count"] else
            "between_activity_intervals" if last is not None and following is not None else
            "traffic_finished_before_event" if last is not None else
            "event_before_traffic" if following is not None else "no_observed_activity")
        window.update(relation=relation,previous_activity_end_ck=last,next_activity_start_ck=following,
            idle_before_ck=cycle-last if last is not None else None,
            idle_after_ck=following-cycle if following is not None else None,
            accepted_before_event=bisect_right(accepted,cycle),
            not_yet_accepted_requests=max(0,len(block.requests)-bisect_right(accepted,cycle)),
            accepted_since_previous_ref=bisect_right(accepted,cycle)-bisect_right(accepted,previous_ref) if previous_ref is not None else bisect_right(accepted,cycle))
        if timing.get("nRFC") is not None:
            end=cycle+timing["nRFC"]
            window.update(recovery_lower_bound_end_ck=end,
                accepted_during_recovery=bisect_left(accepted,end)-bisect_left(accepted,cycle))
        previous_ref=cycle
    for rid,item in outcomes.items():
        item["completed"]=rid in completed
        item["unchecked_reasons"]=dict(item["unchecked_reasons"])
        if "initializing_writes" in item:
            item["initializing_writes"]=sorted(item["initializing_writes"])
    edges=[{"request":r.label,"predecessor":label,"event":event}
           for r in block.requests for label,event in r.dependencies]
    dependency_depth={}
    requests_by_label={r.label:r for r in block.requests}
    def depth(label):
        if label not in dependency_depth:
            dependency_depth[label]=max(
                (depth(parent)+1 for parent,event in requests_by_label[label].dependencies),default=0)
        return dependency_depth[label]
    for request in block.requests:
        depth(request.label)
    summary={"request_count":len(block.requests),"read_count":len(reads),
        "write_count":len(block.requests)-len(reads),"dependency_edges":len(edges),
        "longest_dependency_path_edges":max(dependency_depth.values(),default=0),
        "checked_read_events":sum(x["checked_beats"] for x in outcomes.values()),
        "checked_read_requests":sum(x["checked_beats"]>0 for x in outcomes.values()),
        "unchecked_read_events":sum(x["unchecked_beats"] for x in outcomes.values()),
        "peak_pending_requests":peak,"max_pending_at_refresh":max((x["pending_count"] for x in refresh),default=0),
        "completion_cycles":plan_ck(record["completion_cycles"]) if record.get("completion_cycles") is not None else last_completion,
        "direction_changes":direction_changes,"cas_commands":len(services)}
    if trace is not None and "same_bank_competing_cycles" in trace.metadata.get("feedback",{}):
        summary["same_bank_competing_sys_cycles"]=trace.metadata["feedback"]["same_bank_competing_cycles"]
        summary["both_ports_pending_sys_cycles"]=trace.metadata["feedback"].get("both_ports_pending_cycles",0)
    # Preserve the first event, actual overlaps, and events nearest traffic. The
    # full event count and activity intervals make omitted windows explicit.
    def distance(w):
        if w["pending_count"]:return 0
        return min((x for x in (w["idle_before_ck"],w["idle_after_ck"]) if x is not None),default=float("inf"))
    selected=sorted(refresh,key=lambda x:(-x["pending_count"],distance(x),x["cycle"]))[:12]
    if refresh and refresh[0] not in selected:selected=selected[:11]+[refresh[0]]
    windows=sorted(selected,key=lambda x:x["cycle"])
    starts=range(0,max(1,len(services)-4),max(1,(len(services)-4)//6))
    command_windows=[services[i:i+5] for i in list(starts)[:6]] if services else []
    witnesses={}
    observed=transition_tokens(trace,witnesses=witnesses)
    planned=[]
    if trace is not None and trace.backend_id=="opendram":
        from ..opendram_backend import request_arrival_schedule
        boundaries=block.metadata.get("block_boundaries",[])
        cuts=[0,*[b["request_index"] for b in boundaries],len(block.requests)]
        for start,stop in zip(cuts,cuts[1:]):
            local=block.requests[start:stop]
            arrivals=request_arrival_schedule(local,0)
            planned.extend({"request_label":r.label,"source_id":r.source_id,"planned_ck_from_fragment_origin":a*4,
                "accepted_ck":accepted_by_id.get(start+i)} for i,(r,a) in enumerate(zip(local,arrivals)))
    lifecycle=[]
    request_indices={r.label:i for i,r in enumerate(block.requests)}
    boundaries=block.metadata.get("block_boundaries",[])
    fragment_starts=[0,*[b["request_index"] for b in boundaries]]
    fragment_for={i:max(j for j,start in enumerate(fragment_starts) if start<=i)
        for i in range(len(block.requests))}
    for i,r in enumerate(block.requests) if include_lifecycle else ():
        dependencies=[{"label":label,"event":event,"observed_ck":
            (accepted_by_id if event=="accepted" else completed_by_id).get(request_indices[label])}
            for label,event in r.dependencies]
        cycles=service_by_id.get(i,[])
        lifecycle.append({"label":r.label,"source":r.source_id,"fragment_index":fragment_for[i],
            "planned_fragment_ck":r.arrival_cycle,"accepted_ck":accepted_by_id.get(i),
            "first_service_ck":min(cycles) if cycles else None,
            "last_service_ck":max(cycles) if cycles else None,
            "completed_ck":completed_by_id.get(i),"dependency_events":dependencies})
    return {"status":record.get("status"),"correctness":{k:v for k,v in record.get("correctness_flags",{}).items()
            if not k.startswith("confirmed_")},
        "declared_intent":block.metadata.get("intent",""),
        "summary":summary,"declared_dependencies":edges,"read_outcomes":list(outcomes.values()),
        **({"request_lifecycle":lifecycle} if include_lifecycle else {}),
        "observed_interactions":[{"transition":token,"request_labels":[labels[i] for i in sorted(witnesses.get(token,())) if i in labels]}
            for token in sorted(observed)],
        "cross_parent_overlap":fragment_overlap(trace,block),
        "input_timing":{**({"block_boundaries":block.metadata["block_boundaries"]} if block.metadata.get("block_boundaries") else {}),
            **({"planned_arrivals":planned,"planned_arrival_semantics":"Fragment-local minimum issue times, before dependency and response backpressure. Source FIFO arrivals must remain nondecreasing across all requests of that source. A delayed completion may result from periodic READY stalls or dependencies; inspect them before attributing latency to scheduler arbitration."} if planned else {}),
            "total_gap_ck":sum(r.gap or 0 for r in block.requests),
            "nonzero_gaps":[{"request":r.label,"after_request_ck":r.gap,
                **({"request_accepted_ck":accepted_by_id[i],
                    "next_in_program":labels.get(i+1),
                    "next_in_program_accepted_ck":accepted_by_id.get(i+1),
                    "observed_acceptance_delta_ck":accepted_by_id[i+1]-accepted_by_id[i]
                        if i+1 in accepted_by_id else None} if i in accepted_by_id else {})}
                for i,r in enumerate(block.requests) if r.gap],
            "explicit_arrivals":[{"request":r.label,"arrival_cycle_ck":r.arrival_cycle}
                for r in block.requests if r.arrival_cycle is not None]},
        "activity":{"accepted_range_ck":[accepted[0],accepted[-1]] if accepted else None,
            "last_observed_completion_ck":last_completion,
            "accepted_span_ck":accepted[-1]-accepted[0] if accepted else None,
            "intervals":intervals,"refresh_events_observed":len(refresh),
            "refresh_windows_omitted":len(refresh)-len(windows),
            "observation_available":trace is not None,
            "streams":trace.metadata.get("streams",{}) if trace is not None else {}},
        "command_history":{"direction_changes":direction_changes,"resource_transitions":dict(resource_changes),"windows":command_windows},
        "refresh_windows":windows,"events":execution_evidence(trace,block,plan_ck=plan_ck),
        "interpretation":"Pending means accepted without observed interface completion, not internal queue occupancy. Read counts are observed response beats, not bug counts. Missing data checks are not passing checks. Summaries describe outcomes, not generation targets."}


def revision_comparison(parent, child, before, after):
    """Record both gains and losses; never use these deltas as admission rules."""
    old={r["label"]:r for r in parent["requests"]};new={r["label"]:r for r in child["requests"]}
    from .llm_proposals import request_program_execution_key
    def timing(program):
        arrivals=[r["arrival_cycle"] for r in program["requests"] if r.get("arrival_cycle") is not None]
        return {"initial_wait_ck":program["initial_wait"],
            "total_gap_ck":sum(r.get("gap") or 0 for r in program["requests"]),
            **({"block_boundaries":program["block_boundaries"],"arrival_origin":"fragment-local"} if program.get("block_boundaries") else {}),
            "explicit_arrival_range_ck":[min(arrivals),max(arrivals)] if arrivals else None}
    changes=[]
    for label in sorted(old.keys() & new.keys()):
        fields={}
        for field in sorted((old[label].keys() | new[label].keys())-{"label"}):
            a,b=old[label].get(field),new[label].get(field)
            if field=="gap":a,b=a or 0,b or 0
            if a!=b:fields[field]={"before":a,"after":b}
        if fields:changes.append({"label":label,"fields":fields})
    interactions=lambda feedback:{x["transition"]:x for x in feedback.get("observed_interactions",[])}
    old_interactions,new_interactions=interactions(before),interactions(after)
    checked=lambda feedback:{x["label"]:x["checked_beats"] for x in feedback.get("read_outcomes",[]) if x["checked_beats"]}
    return {"before":before["summary"],"after":after["summary"],
        "data_check_changes":{"lost":[{"request_label":label,"checked_events_before":value,
            "checked_events_after":checked(after).get(label,0),
            "dependencies_before":old[label].get("dependencies",[]),
            "dependencies_after":new.get(label,{}).get("dependencies",[]),
            "request_removed":label not in new}
            for label,value in checked(before).items() if checked(after).get(label,0)<value],
            "gained":[{"request_label":label,"checked_events_before":checked(before).get(label,0),
                "checked_events_after":value} for label,value in checked(after).items()
                if value>checked(before).get(label,0)]},
        "interaction_changes":{"gained":[new_interactions[k] for k in sorted(new_interactions.keys()-old_interactions.keys())],
            "lost":[old_interactions[k] for k in sorted(old_interactions.keys()-new_interactions.keys())],
            "retained_count":len(old_interactions.keys()&new_interactions.keys()),
            "overlap_before":before.get("cross_parent_overlap"),
            "overlap_after":after.get("cross_parent_overlap"),
            "checked_reads_before":checked(before),
            "checked_reads_after":checked(after)},
        "timing_before":timing(parent),"timing_after":timing(child),
        "changed_request_fields":changes[:16],"changed_request_fields_omitted":max(0,len(changes)-16),
        "execution_input_changed":request_program_execution_key(parent)!=request_program_execution_key(child),
        "intent_before":parent.get("intent",""),"intent_after":child.get("intent",""),
        "revision_before":parent.get("revision",""),"revision_after":child.get("revision",""),
        "event_relations_before":before.get("refresh_windows",[]),
        "event_relations_after":after.get("refresh_windows",[]),
        "delta":{key:after["summary"][key]-value for key,value in before["summary"].items()
                 if isinstance(value,(int,float)) and isinstance(after["summary"].get(key),(int,float))},
        "initial_wait":{"before":parent["initial_wait"],"after":child["initial_wait"]},
        "added_labels":sorted(new.keys()-old.keys()),"removed_labels":sorted(old.keys()-new.keys()),
        "changed_labels":sorted(k for k in old.keys() & new.keys() if old[k]!=new[k])}


def validate_checked_read_contract(parent, child, checked_reads, feature_limits=None, *, require_data_order=False,
                                  initializing_writes=None):
    """Keep checked read semantics and their initializing writes intact across revisions."""
    if not checked_reads:return
    old={r["label"]:r for r in parent["requests"]};new={r["label"]:r for r in child["requests"]}
    paths={}
    for label in old:
        ancestors=set();stack=[label]
        while stack:
            current=stack.pop()
            if current in ancestors or current not in old:continue
            ancestors.add(current)
            stack.extend(predecessor for predecessor,_ in old[current].get("dependencies",[]))
        paths[label]=ancestors
    def footprint(raw):
        from ..ir import RequestSpec, SemanticBlock
        from .bridge import protected_request_addresses
        address=encode(raw["bank"],raw["row"],raw["column"])
        request=RequestSpec(raw["op"],address,label=raw["label"],
            byte_offset=raw.get("byte_offset",0),burst_length=raw.get("burst_length",1))
        return protected_request_addresses(SemanticBlock("checked-read-footprint","revision",(request,)),
            (feature_limits or {}).get("platform","ramulator2"),
            beat_bytes=(feature_limits or {}).get("beat_bytes"))
    old_footprints={label:footprint(raw) for label,raw in old.items()}
    def completed_path(program, before, after):
        pending=[after];seen=set()
        while pending:
            current=pending.pop()
            if current in seen:continue
            seen.add(current)
            for predecessor,event in program.get(current,{}).get("dependencies",[]):
                if event!="completed":continue
                if predecessor==before:return True
                pending.append(predecessor)
        return False
    writes_by_read={label:{ancestor for ancestor in paths.get(label,())
        if old[ancestor].get("op")=="WRITE" and old_footprints[ancestor]&old_footprints[label]}
        for label in checked_reads}
    for label,writes in (initializing_writes or {}).items():
        if label in writes_by_read:
            writes_by_read[label].update(write for write in writes if write in old)
    overlapping_writes={label:{write_label for write_label,write in old.items()
        if write.get("op")=="WRITE" and old_footprints[write_label]&old_footprints[label]}
        for label in checked_reads}
    # Protect the checked response and the writes that initialize its bytes.
    # Intermediate requests may be rescheduled or reconnected as long as a
    # completed dependency path still orders each initializer before the read.
    protected=set(checked_reads)
    for writes in writes_by_read.values():protected.update(writes)
    for writes in overlapping_writes.values():protected.update(writes)
    fields={"op","burst_length",
        "transaction_id","write_data","byte_enable","beat_data","beat_byte_enable",
        "expected_data","fault_xor_mask"}
    def field_value(raw, field):
        value=raw.get(field,1 if field=="burst_length" else 0 if field=="fault_xor_mask" else None)
        if field in {"beat_data","beat_byte_enable"}:
            return tuple(int(x,16) if isinstance(x,str) and x.startswith(("0x","0X")) else x for x in (value or ()))
        if field in {"write_data","byte_enable","fault_xor_mask"} and isinstance(value,str) and value.startswith(("0x","0X")):
            return int(value,16)
        return value
    address_fields=("bank","row","column","byte_offset")
    deltas={}
    changes=[]
    for label in sorted(protected):
        before=old.get(label);after=new.get(label)
        if after is None:
            changes.append({"label":label,"reason":"request_removed"});continue
        changed={field:{"before":before.get(field),"after":after.get(field)} for field in fields
            if field_value(before,field)!=field_value(after,field)}
        if changed:changes.append({"label":label,"fields":changed})
        deltas[label]=tuple((after.get(field,0) or 0)-(before.get(field,0) or 0) for field in address_fields)
    for label in sorted(checked_reads):
        request=old.get(label)
        if request is None or label not in deltas:continue
        writes=writes_by_read[label]
        for write_label in writes:
            if not completed_path(new,write_label,label):
                changes.append({"label":label,"reason":"initializing_write_not_completed_before_checked_read",
                    "write_label":write_label})
        if writes and any(deltas.get(write)!=(deltas[label]) for write in writes):
            changes.append({"label":label,"reason":"read_and_initializing_write_moved_differently",
                "read_address_delta":deltas[label],"write_address_deltas":{write:deltas.get(write) for write in writes}})
        if not writes and any(deltas[label]):
            changes.append({"label":label,"reason":"checked_read_moved_without_initializing_write"})
        revised=new[label]
        read_footprint=footprint(revised)
        for write_label,write in new.items():
            if write.get("op")!="WRITE" or not (footprint(write)&read_footprint):continue
            write_before_read=completed_path(new,write_label,label)
            read_before_write=completed_path(new,label,write_label)
            if require_data_order and not (write_before_read or read_before_write):
                changes.append({"label":label,"reason":"overlapping_write_is_unordered_with_checked_read",
                    "write_label":write_label})
                continue
            before_write=old.get(write_label)
            prior_overlap=(before_write is not None and old_footprints[write_label]&old_footprints[label])
            same_move=(all((write.get(field,0) or 0)-(before_write.get(field,0) or 0) ==
                (revised.get(field,0) or 0)-(request.get(field,0) or 0)
                for field in ("bank","row","column","byte_offset")) and
                all((set(map(tuple,write.get(field,())))==set(map(tuple,before_write.get(field,()))) if field=="dependencies"
                     else field_value(write,field)==field_value(before_write,field)) for field in
                    ("op","burst_length","write_data","byte_enable","beat_data","beat_byte_enable","dependencies"))
                if prior_overlap else False)
            if not (write_before_read or read_before_write or (same_move and not require_data_order)):
                changes.append({"label":label,"reason":"overlapping_write_is_unordered_with_checked_read",
                    "write_label":write_label})
    if changes:
        raise ValueError("revision changes a previously checked read or its data-initializing write path: "+
            json.dumps(changes,separators=(",",":")))
    context_labels=set(protected)
    for writes in overlapping_writes.values():context_labels.update(writes)
    for label in checked_reads:context_labels.update(paths.get(label,()))
    return context_labels


def checked_read_path_labels(parent, checked_reads, feature_limits=None):
    return validate_checked_read_contract(parent,parent,checked_reads,feature_limits)


def exploration_goal_can_continue(goal):
    """Stop repeating an inherited interaction after unsuccessful revisions."""
    if goal.get("outcome")=="reached":return False
    if goal.get("metric") in {"direction_changes","cas_commands"}:return False
    stagnant=goal.get("stagnant_attempts",0)
    if goal.get("metric")=="interaction_observed" and stagnant>=1:return False
    return stagnant<2


def exploration_goal_identity(goal):
    """Canonical measurement identity; prose changes do not create a new goal."""
    metric=goal.get("metric")
    fields=("metric","direction","event_sequence","target_transition")
    if metric not in {"event_sequence_occurrences","interaction_observed"}:
        fields+=("target","crossover_child","goal_origin")
    value={k:goal.get(k) for k in fields}
    if goal.get("request_groups"):
        value["request_groups"]=sorted(sorted(set(g)) for g in goal["request_groups"])
        value["goal_origin"]=goal.get("goal_origin")
    if value["event_sequence"]:
        spec=value["event_sequence"]
        pairs=max(0,sum(k!="REF" for k in spec["kinds"])-1)
        value["event_sequence"]={"kinds":spec["kinds"],
            "resource_relations":spec.get("resource_relations",[spec.get("resource_relation","any")]*pairs),
            "request_labels":sorted(set(spec.get("request_labels",[]))),
            "request_relation":spec.get("request_relation","any")}
    return digest(value)[:16]


def exploration_goal_distance(left, right):
    """Compare measured questions by the behavior dimensions they test."""
    distance=0
    for field in ("metric","direction"):
        distance+=left.get(field)!=right.get(field)
    for field in ("target_transition",):
        distance+=left.get(field)!=right.get(field)
    a=left.get("event_sequence") or {};b=right.get("event_sequence") or {}
    ak=a.get("kinds",[]);bk=b.get("kinds",[])
    distance+=abs(len(ak)-len(bk))+sum(x!=y for x,y in zip(ak,bk))
    def relations(spec):
        count=max(0,sum(k!="REF" for k in spec.get("kinds",[]))-1)
        return spec.get("resource_relations",[spec.get("resource_relation","any")]*count)
    ar=relations(a);br=relations(b)
    distance+=abs(len(ar)-len(br))+sum(x!=y for x,y in zip(ar,br))
    distance+=a.get("request_relation","any")!=b.get("request_relation","any")
    return distance


def exhausted_inherited_targets(events, candidate_digest):
    """Return crossover targets already tried without realization on this child."""
    attempted={}
    start=0
    for index,event in enumerate(events):
        if event.get("candidate_digest")==candidate_digest and event.get("interaction_transfer"):
            start=index
    for event in events[start:]:
        if candidate_digest not in event.get("parent_ids",[]):continue
        plan=event.get("exploration_plan") or {}
        transition=plan.get("target_transition")
        outcome=event.get("exploration_outcome") or {}
        if transition and outcome.get("metric")=="interaction_observed":
            attempted[transition]=outcome.get("outcome")
    return {transition for transition,outcome in attempted.items() if outcome!="reached"}


def request_services(trace, *, classify=False):
    """Project observed physical CAS to request beats without duplicating commands.

    Width converters can service several interface beats with one DFI CAS. Each
    projected service retains that CAS's actual cycle and independently derived
    hit/miss classification. Command/state/timing consumers still see only DFI.
    """
    commands=_command_events(trace);indices=defaultdict(int);result=[]
    facts=_facts(commands) if classify else None
    for c in (facts["cas"] if facts is not None else (c for c in commands if c["cmd"] in CAS_COMMANDS)):
        key=(c["rank"],c["bank"]);index=indices[key];indices[key]+=1
        refs=c.get("request_beats")
        if refs is None:
            refs=[{"request_id":c["request_id"],"beat_index":c.get("beat_index",0)}] if "request_id" in c else []
        result.extend({**c,**ref,**({"service":facts["services"][key][index]} if facts is not None else {})} for ref in refs)
    return result


def suffix_signature(record, trace):
    """All suffix requests must receive CAS and completion, not only a subset."""
    boundary=record.get("suffix_boundary_cycle");start=record.get("suffix_request_start")
    if boundary is None or start is None or trace is None:return None
    resets=[i for i,e in enumerate(trace.events) if e.payload.get("kind")=="reset_asserted"]
    epoch_start=max((i for i in resets if trace.events[i].cycle<=boundary),default=0)
    boundaries=[epoch_start]+[i for i in resets if i>epoch_start]+[len(trace.events)]
    labels={}
    completed={e.payload["request_id"]:e.cycle for e in trace.events if
               (e.kind=="completed" or e.kind=="rtl_event" and e.payload.get("kind")=="write_interface_completed")
               and "request_id" in e.payload}
    stop=start+record["suffix_request_count"] if "suffix_request_count" in record else None
    expected={e.payload["request_id"]:e.payload.get("burst_length",1) for e in trace.events if e.kind=="request" and
              e.payload["request_id"]>=start and (stop is None or e.payload["request_id"]<stop)}
    # Match the coverage evaluator's reset epochs. Keep services on both sides;
    # only the reconstructed open-row history restarts at system reset.
    for epoch,(begin,end) in enumerate(zip(boundaries,boundaries[1:])):
        for c in request_services(replace(trace,events=trace.events[begin:end]),classify=True):
            rid=c.get("request_id")
            if rid in expected and rid in completed:
                beat=c.get("beat_index",0)
                labels[rid,beat]=(rid-start,c["bank"],c["row"],"READ" if c["cmd"].startswith("RD") else "WRITE",c["service"],beat,epoch,c["cycle"]-boundary,completed[rid]-boundary)
    required={(rid,beat) for rid,length in expected.items() for beat in range(length)}
    if not required or set(labels)!=required:return None
    first_epoch=min(item[6] for item in labels.values())
    return tuple((*labels[key][:6],labels[key][6]-first_epoch,*labels[key][-2:]) for key in sorted(labels))


def retained(reference, shorter, tolerance):
    if not reference or not shorter or len(reference)!=len(shorter):return False
    return all(a[:-2]==b[:-2] and all(abs(x-y)<=tolerance for x,y in zip(a[-2:],b[-2:])) for a,b in zip(reference,shorter))


def refresh_relations(record, trace, selected):
    """Observed REF between identified suffix services, in the same rank."""
    if trace is None:return []
    start=record.get("suffix_request_start")
    if start is None:return []
    commands=_command_events(trace)
    services=[c for c in request_services(trace) if c.get("request_id",-1)-start in selected]
    result=[]
    for rank in sorted({c["rank"] for c in services}):
        ordered=[c for c in services if c["rank"]==rank]
        for left,right in zip(ordered,ordered[1:]):
            refs=[c for c in commands if c["cmd"]=="REF" and c["rank"]==rank and left["cycle"]<c["cycle"]<right["cycle"]]
            if refs:
                result.append({"before":left["request_id"]-start,"after":right["request_id"]-start,
                    "before_beat":left.get("beat_index",0),"after_beat":right.get("beat_index",0),
                    "rank":rank,"count":len(refs),"before_offset":left["cycle"]-record["suffix_boundary_cycle"],
                    "after_offset":right["cycle"]-record["suffix_boundary_cycle"]})
    return result


def refresh_relations_preserved(contract, record, trace):
    required=contract.get("refresh_relations",[])
    exclusions=contract.get("row_history_windows",contract.get("refresh_exclusions",[]))
    if not required and not exclusions:return True
    if trace is None or record.get("status")!="accepted":return False
    commands=_command_events(trace)
    refreshes=defaultdict(list)
    for command in commands:
        if command["cmd"]=="REF":refreshes[command["rank"]].append(command["cycle"])
    services={(c["request_id"]-record["suffix_request_start"],c.get("beat_index",0)):c
        for c in request_services(trace) if "request_id" in c}
    for gap in exclusions:
        before=services.get((gap["before"],gap["before_beat"])) if gap["before"] is not None else {"cycle":record["suffix_boundary_cycle"]}
        after=services.get((gap["after"],gap["after_beat"]))
        if before is None or after is None or before["cycle"]>after["cycle"]:return False
        refs=refreshes[gap["rank"]]
        if bisect_left(refs,after["cycle"])>bisect_right(refs,before["cycle"]):return False
    for prefix in contract.get("refresh_prefixes",[]):
        relation=next(r for r in required if r["rank"]==prefix["rank"])
        before=next((c["cycle"] for c in request_services(trace)
            if c.get("request_id",-1)-record["suffix_request_start"]==relation["before"]
            and c.get("beat_index",0)==relation["before_beat"] and c["rank"]==relation["rank"]),None)
        if before is None:return False
        count=sum(c["cmd"]=="REF" and c["rank"]==prefix["rank"]
            and record["suffix_boundary_cycle"]<=c["cycle"]<=before for c in _command_events(trace))
        if count!=prefix["count"]:return False
    for relation in required:
        before=services.get((relation["before"],relation["before_beat"]))
        after=services.get((relation["after"],relation["after_beat"]))
        if before is None or after is None or before["rank"]!=relation["rank"] or after["rank"]!=relation["rank"]:
            return False
        refs=refreshes[relation["rank"]]
        if before["cycle"]>=after["cycle"] or bisect_left(refs,after["cycle"])-bisect_right(refs,before["cycle"])<relation["count"]:
            return False
    return True


def refresh_entry_window(contract, record, trace, planned, quantum=1):
    """Place a suffix around an observed autonomous REF; never issue REF."""
    relations=contract.get("refresh_relations",[])
    exclusions=contract.get("row_history_windows",contract.get("refresh_exclusions",[]))
    if not relations and not exclusions:return None
    commands=_command_events(trace);boundary=record["suffix_boundary_cycle"]
    # Service offsets belong to this context probe, not to the donor schedule.
    # Keep the donor's event identities and obligations, and remeasure their time.
    services={(c["request_id"]-record["suffix_request_start"],c.get("beat_index",0)):c
        for c in request_services(trace) if "request_id" in c}
    measured=0
    def retime(relation):
        nonlocal measured
        result=dict(relation)
        for endpoint in ("before","after"):
            if relation[endpoint] is None:
                result[endpoint+"_offset"]=0
                continue
            service=services.get((relation[endpoint],relation[endpoint+"_beat"]))
            if service is None:
                # Old saved contracts without service traces remain readable.
                if "order_policy" in contract:return None
            else:
                result[endpoint+"_offset"]=service["cycle"]-boundary
                measured+=1
        return result
    relations=[retime(r) for r in relations];exclusions=[retime(r) for r in exclusions]
    if any(r is None for r in relations+exclusions):return None
    # A reset inside the suffix restarts its maintenance phase. Delaying entry
    # shifts that reset too, so post-reset events cannot constrain pre-reset
    # entry by translation against absolute REF times from the context probe.
    reset=min((e.cycle for e in trace.events if e.payload.get("kind")=="reset_asserted"
        and e.cycle>=boundary),default=trace.payload_cycles+1)
    relations=[r for r in relations if boundary+r["after_offset"]<reset]
    exclusions=[r for r in exclusions if boundary+r["after_offset"]<reset]
    if not relations and not exclusions:return None
    previous_reset=max((e.cycle for e in trace.events if e.payload.get("kind")=="reset_asserted"
        and e.cycle<boundary),default=-1)
    timing=trace.metadata.get("reference_timing",trace.metadata.get("timing",{}))
    period=timing.get("nREFI",0)
    refresh_schedule={}
    for rank in {r["rank"] for r in relations+exclusions}:
        observed=[c["cycle"] for c in commands if c["cmd"]=="REF" and c["rank"]==rank
            and previous_reset<c["cycle"]<reset]
        anchor=next((c for c in reversed(observed) if c<=boundary),None)
        if anchor is None:anchor=next(iter(observed),None)
        # The next refresh belongs to the current controller epoch. Reconstruct
        # its cadence from measured phase and configured period, never from the
        # observation tail after a future reset. Execution still checks all REF.
        if period and anchor is not None and reset<=trace.payload_cycles:
            first=anchor
            while first-period>=0:first-=period
            refresh_schedule[rank]=sorted(set(observed+[c for c in range(first,trace.payload_cycles+period,period) if c>=reset]))
        else:refresh_schedule[rank]=observed
    requests={e.payload["request_id"]:(e.cycle,e.payload.get("op")) for e in trace.events if e.kind=="request"}
    durations=[e.cycle-requests[e.payload["request_id"]][0] for e in trace.events if e.kind=="completed"
               and e.payload.get("request_id") in requests and requests[e.payload["request_id"]][1]=="READ"]
    # Measured service latency estimates lowering only. Real boundary and REF
    # relations are checked after execution, including any scheduler displacement.
    request_cycles=sorted(durations)[len(durations)//2] if durations else 4*planned.state_before.timings.get("nRCD",16)
    # Preparation requests drain individually. Their measured completion latency
    # already includes controller timing; charge only boundary alignment here.
    earliest=boundary+sum(o.get("cycles",0) for o in planned.operations)+sum(o["op"] in {"READ","WRITE"} for o in planned.operations)*(request_cycles+quantum)
    # Intersect the entry windows for every required relation. Use observed
    # REF times; arbitration can displace actual refresh from its nominal period.
    windows=[(earliest,trace.payload_cycles)]
    prefixes={r["rank"]:r for r in contract.get("refresh_prefixes",[])}
    for relation in relations:
        low=relation["before_offset"]+quantum
        high=relation["after_offset"]-quantum
        if high<=low:return None
        refs=refresh_schedule[relation["rank"]]
        count=relation["count"];allowed=[]
        for index in range(len(refs)-count+1):
            lo=refs[index+count-1]-high;hi=refs[index]-low
            prefix=prefixes.get(relation["rank"])
            if prefix and relation is next((r for r in relations if r["rank"]==relation["rank"]),None):
                # Preserve refreshes before the first protected service pair too.
                # A reloaded timer can coexist with a pending refresh request.
                prior=index-prefix["count"]
                if prior<0:continue
                if prior>0:lo=max(lo,refs[prior-1]+quantum)
                hi=min(hi,refs[prior]-quantum)
            if hi>=lo:allowed.append((lo,hi))
        intersections=sorted((max(a,c),min(b,d)) for a,b in windows for c,d in allowed if max(a,c)<=min(b,d))
        windows=[]
        for lo,hi in intersections:
            if windows and lo<=windows[-1][1]:windows[-1]=(windows[-1][0],max(hi,windows[-1][1]))
            else:windows.append((lo,hi))
        if not windows:return None
    # Only the observed command ancestry needed by a hit/conflict is protected.
    for gap in exclusions:
        for refresh_cycle in refresh_schedule[gap["rank"]]:
            low=refresh_cycle-gap["after_offset"]+1
            high=refresh_cycle-gap["before_offset"]-1
            if low>high:continue
            remaining=[]
            for lo,hi in windows:
                if hi<low or lo>high:remaining.append((lo,hi));continue
                if lo<low:remaining.append((lo,min(hi,low-1)))
                if hi>high:remaining.append((max(lo,high+1),hi))
            windows=remaining
            if not windows:return None
    for lo,hi in windows:
        lo=((lo+quantum-1)//quantum)*quantum;hi=(hi//quantum)*quantum
        if hi-lo>=2*quantum:
            return {"minimum":lo,"maximum":hi,"request_cycles":request_cycles,
                "refresh_relation_count":len(relations),"alignment":"current_probe_service_offsets",
                "measured_service_endpoints":measured,"row_history_window_count":len(exclusions),
                "quantum":quantum,"planning_boundary":boundary,"phase_epoch_start":previous_reset,
                "probe_suffix_reset":reset if reset<=trace.payload_cycles else None,
                "refresh_schedule_policy":"measured_phase_current_reset_epoch"}
    return None


def row_history_windows(record, trace, signature, selected):
    """Protect only CAS ancestry establishing a selected row hit or recovery.

    Classification comes from the shared command oracle. Independent accesses
    and row misses impose no refresh-free interval. A hit needs a serviced open
    row; a recovery needs a serviced old row through PRE, ACT and the new CAS.
    Reset epochs and auto-precharge cannot supply an ancestor.
    """
    start=record["suffix_request_start"];boundary=record["suffix_boundary_cycle"]
    targets={(x[0],x[5]):x for x in signature if x[0] in selected and x[4] in {"hit","conflict"}}
    commands=_command_events(trace);services=request_services(trace)
    resets=[e.cycle for e in trace.events if e.payload.get("kind")=="reset_asserted"]
    result=[]
    for service in services:
        key=(service["request_id"]-start,service.get("beat_index",0))
        item=targets.get(key)
        if item is None:continue
        epoch=max((c for c in resets if c<=service["cycle"]),default=-1)
        history=[c for c in commands if epoch<c["cycle"]<service["cycle"] and
            c["rank"]==service["rank"] and c["bank"]==service["bank"]]
        previous=next((c for c in reversed(history) if c["cmd"] in CAS_COMMANDS),None)
        if previous is None:continue
        refs=previous.get("request_beats") or ([previous] if "request_id" in previous else [])
        anchor=next((r for r in refs if r["request_id"]>=start),None)
        # A predecessor in retained context is represented by the actual entry;
        # its serviced-row state is separately required by suffix_projection.
        before=anchor["request_id"]-start if anchor is not None else None
        result.append({"before":before,"before_beat":anchor.get("beat_index",0) if anchor else 0,
            "after":key[0],"after_beat":key[1],"rank":service["rank"],"bank":service["bank"],
            "reason":"serviced_row_hit" if item[4]=="hit" else "serviced_row_pre_act_recovery",
            "before_offset":previous["cycle"]-boundary if anchor else 0,
            "after_offset":service["cycle"]-boundary})
    return result


def behavior_contract(record, trace):
    """Fix first-bank service and observed direction-change requirements before reuse."""
    if trace is None:return None
    signature=suffix_signature(record,trace)
    if not signature:return None
    start=record["suffix_request_start"]
    by_id={item[0] for item in signature}
    by_beat={(item[0],item[5]):item for item in signature}
    service_order=[(c["request_id"]-start,c.get("beat_index",0)) for c in request_services(trace) if
        c.get("request_id",-1)-start in by_id]
    selected=set();banks=set();previous=None;previous_epoch=None
    for index in service_order:
        item=by_beat[index]
        if item[6]!=previous_epoch:previous=None
        bank=(item[6],item[1])
        if bank not in banks or previous is not None and item[3]!=previous:
            selected.add(item[0]);banks.add(bank)
        previous=item[3];previous_epoch=item[6]
    checked_beats={(e.payload["request_id"]-start,e.payload.get("beat_index",0)) for e in trace.events
        if e.kind in {"completed","read_beat"} and e.payload.get("checked")==1 and
        e.payload.get("match",1)==1 and e.payload.get("request_id",-1)-start in by_id}
    checked={i for i,_ in checked_beats}
    selected.update(checked)
    order=[[c["request_id"]-start,c.get("beat_index",0)] for c in request_services(trace) if
        c.get("request_id",-1)-start in selected]
    relations=refresh_relations(record,trace,selected)
    commands=_command_events(trace);prefixes=[]
    history=row_history_windows(record,trace,signature,selected)
    # A miss after REF depends on clearing the last serviced row in that bank,
    # even when that predecessor was not selected as a target service. Preserve
    # its relation to REF as well as the relations between selected services.
    previous_by_bank={}
    for service in request_services(trace):
        index=(service["request_id"]-start,service.get("beat_index",0))
        item=by_beat.get(index)
        if item is None:continue
        bank=(item[6],service["rank"],service["bank"])
        previous=previous_by_bank.get(bank)
        if (item[0] in selected and item[4]=="miss" and previous is not None
                and previous["cmd"] not in {"RDA","WRA"} and not previous.get("auto_precharge")):
            refs=[c for c in commands if c["cmd"]=="REF" and c["rank"]==service["rank"]
                and previous["cycle"]<c["cycle"]<service["cycle"]]
            if refs:
                relation={"before":previous["request_id"]-start,"before_beat":previous.get("beat_index",0),
                    "after":index[0],"after_beat":index[1],"rank":service["rank"],"count":len(refs),
                    "before_offset":previous["cycle"]-record["suffix_boundary_cycle"],
                    "after_offset":service["cycle"]-record["suffix_boundary_cycle"]}
                if relation not in relations:relations.append(relation)
        previous_by_bank[bank]=service
    for rank in sorted({r["rank"] for r in relations}):
        first=next(r for r in relations if r["rank"]==rank)
        before=record["suffix_boundary_cycle"]+first["before_offset"]
        prefixes.append({"rank":rank,"before_offset":first["before_offset"],
            "count":sum(c["cmd"]=="REF" and c["rank"]==rank and record["suffix_boundary_cycle"]<=c["cycle"]<=before for c in commands)})
    # Preserve causal resource/direction order, rather than the incidental
    # interleaving of independent same-direction services on different banks.
    # Refresh edges and checked data remain separate, mandatory obligations.
    ordered=[by_beat[tuple(index)] for index in order]
    edges=[]
    requests={e.payload["request_id"]-start:e.payload for e in trace.events if e.kind=="request"}
    accepted={e.payload["request_id"]-start:e.cycle for e in trace.events if e.kind=="request"}
    completed={e.payload["request_id"]-start:e.cycle for e in trace.events if
        e.kind=="completed" or e.kind=="rtl_event" and e.payload.get("kind")=="write_interface_completed"}
    ancestors=[]
    for j,right in enumerate(ordered):
        reachable=0
        for i in range(j-1,-1,-1):
            if reachable & (1<<i):continue
            left=ordered[i]
            a,b=requests.get(left[0],{}),requests.get(right[0],{})
            separated=(left[0] in completed and right[0] in accepted and completed[left[0]]<=accepted[right[0]])
            # Interface beat/ID order constrains responses, not independent
            # physical CAS on different banks. The backend checks AXI ordering.
            if left[6]!=right[6] or left[1]==right[1] or left[3]!=right[3] or separated:
                edges.append([[left[0],left[5]],[right[0],right[5]]])
                reachable |= (1<<i) | ancestors[i]
        ancestors.append(reachable)
    return {"services":[list(x[:-2]) for x in signature if x[0] in selected],
        "command_order":order,"checked_reads":sorted(checked),
        "command_order_edges":edges,"order_policy":"resource_direction_partial_order",
        "checked_read_beats":[list(x) for x in sorted(checked_beats)],
        "refresh_relations":relations,"refresh_prefixes":prefixes,"row_history_windows":history}


def preserves_behavior(contract, record, trace):
    if not contract or trace is None or record.get("status")!="accepted":return False
    signature=suffix_signature(record,trace)
    if not signature:return False
    selected={x[0] for x in contract["services"]};start=record["suffix_request_start"]
    services=[list(x[:-2]) for x in signature if x[0] in selected]
    order=[[c["request_id"]-start,c.get("beat_index",0)] for c in request_services(trace) if
        c.get("request_id",-1)-start in selected]
    checked_beats={(e.payload["request_id"]-start,e.payload.get("beat_index",0)) for e in trace.events
        if e.kind in {"completed","read_beat"} and e.payload.get("checked")==1 and
        e.payload.get("match",1)==1 and e.payload.get("request_id",-1)-start in selected}
    checked={i for i,_ in checked_beats}
    if "command_order_edges" in contract:
        positions={tuple(index):i for i,index in enumerate(order)}
        order_preserved=(set(positions)=={tuple(index) for index in contract["command_order"]} and
            all(tuple(a) in positions and tuple(b) in positions and positions[tuple(a)]<positions[tuple(b)]
                for a,b in contract["command_order_edges"]))
    else:
        order_preserved=order==contract["command_order"]
    return (services==contract["services"] and order_preserved and
        set(contract["checked_reads"])<=checked and
        {tuple(x) for x in contract.get("checked_read_beats",[])}<=checked_beats and
        refresh_relations_preserved(contract,record,trace))


def suffix_projection(trace, suffix, cycle=None):
    """Only suffix-relevant banks/direction/windows; no imaginary opposite direction."""
    # Finished traces are padded to the observation horizon. Bridge targets
    # belong to the live prefix boundary, not to that later idle/refresh state.
    boundary = trace.payload_cycles if cycle is None else int(cycle)
    from .execution import planning_state
    state=planning_state(trace,boundary)
    touched={decode(address)[0] for address in protected_request_addresses(suffix,trace.backend_id,
        beat_bytes=trace.metadata.get("interface_beat_bytes"))}
    # Closed is meaningful state too: omitting it aliases a closed bank with
    # an unconstrained bank and can let contraction change the first CAS.
    rows={str(b):state.banks[b]["row"] for b in sorted(touched)}
    # Compare the complete suffix-relevant timing window.  A zero bound is
    # meaningful even when the short context has no timer entry: absent timer
    # means no observed remaining restriction, not an unobservable window.
    timing_remaining_max={f"b{bank}:{kind}":state.remaining(f"b{bank}:{kind}")
                          for bank in sorted(touched) for kind in ("act","read","write","pre")}
    fields={"bank_rows":rows,"idle":True,"timing_remaining_max":timing_remaining_max,
        "bank_serviced":{str(b):state.banks[b]["serviced"] for b in sorted(touched) if rows[str(b)] is not None}}
    if state.last_direction is not None:fields["last_direction"]=state.last_direction
    # A closed-row target requires an observed refresh, rather than an issued PRE.
    return Precondition(fields=fields),{"bank_rows":rows,"open_rows":{str(b):row for b,row in rows.items() if row is not None},"closed_banks":sorted(b for b in touched if state.banks[b]["row"] is None),
        "direction":state.last_direction,"refresh_age":state.refresh_age,
        "timing_remaining":{k:state.remaining(k) for k in state.timing_timers if int(k.split(':')[0][1:]) in touched and state.remaining(k)}}


class ScopeRegistry:
    def __init__(self,model):
        self.model=model;self.points=tuple(type("Point",(),{"point_id":i["id"],"predicate":i["predicate"]})() for i in model["items"])
    def digest(self):return digest(self.model)
    def evaluate(self,trace):
        return tuple(PointHit(r["id"],r["status"]=="hit",r["count"],r["status"],r.get("reason")) for r in scope.evaluate(trace,self.model)["bins"])


class SearchEvaluator:
    """Evaluate candidates against the canonical frozen benchmark."""
    def __init__(self,method,seed,out,*,limit=None,phase="search",protocol_path=None,scope_freeze=None):
        self.protocol_path=Path(protocol_path or os.environ.get("DDRCTRL_PROTOCOL", PROTOCOL))
        self.protocol=json.loads(self.protocol_path.read_text());self.method=method;self.seed=seed;self.phase=phase
        if self.protocol_path.resolve() == FORMAL_PROTOCOL.resolve() and self.protocol.get("status") != "frozen_formal":
            raise ValueError("formal v5 campaign is blocked until baseline review closes and the protocol is refrozen")
        self.freeze_dir=Path(scope_freeze or os.environ.get("DDRCTRL_SCOPE_FREEZE",
                                 OUT/"ramulator2"))
        formal = self.protocol.get("status") == "frozen_formal"
        if formal and not (self.freeze_dir/"freeze.json").is_file():
            raise ValueError("formal v5 requires its exact predeclared scope-v2 freeze; no historical fallback is permitted")
        if (self.freeze_dir/"freeze.json").exists():
            frozen=json.loads((self.freeze_dir/"freeze.json").read_text())
            self.runtime=frozen.get("runtime_hashes", {})
            self.config=json.loads((self.freeze_dir/"config.json").read_text())
            self.model=json.loads((self.freeze_dir/"public_model.json").read_text())
            self.freeze_hash=sha(self.freeze_dir/"freeze.json")
            if formal:
                from .scope_freeze import verify_freeze
                if self.freeze_hash != self.protocol.get("scope_freeze_sha256"):
                    raise ValueError("formal v5 scope freeze hash differs from the frozen protocol")
                verification=verify_freeze("ramulator2", directory=self.freeze_dir)
                if verification["status"] != "verified":
                    raise ValueError("formal v5 scope freeze verification failed")
        else:
            raise ValueError("missing canonical benchmark freeze: " + str(self.freeze_dir))
        if any(i.get("split")=="held_out" for i in self.model["items"]):raise ValueError("hidden point in public model")
        self.historical_runtime=dict(self.runtime)
        from .scope_freeze import native_runtime_hashes
        actual_runtime=native_runtime_hashes()
        if formal and any(self.runtime.get(p)!=h for p,h in actual_runtime.items()):
            raise ValueError("actual native runtime is not pinned by formal freeze")
        self.runtime=actual_runtime
        self.registry=ScopeRegistry(self.model);self.limit=limit or self.protocol["search"]["true_evaluations"]
        self.max_requests=self.protocol["search"]["max_requests"];self.horizon=self.config["max_cycles"]
        self.directory=Path(out)/phase/method/f"seed-{seed}"
        if self.directory.exists():raise ValueError("preserve existing campaign: "+str(self.directory))
        self.directory.mkdir(parents=True);self.records=[];self.cache={};self.runtime_workloads={};self.invocations=0;self.attempts=0;self.started=time.monotonic()
        sources=sorted((ROOT/"src/ddrctrl").rglob("*.py"))
        write(self.directory/"manifest.json",{"status":"formal_comparison" if self.protocol.get("status")=="frozen_formal" else "development_not_formal_comparison","method":method,"seed":seed,"protocol":self.protocol,
            "protocol_hash":sha(self.protocol_path),"scope_freeze_sha256":sha(self.freeze_dir/"freeze.json") if (self.freeze_dir/"freeze.json").exists() else None,
            "evaluation_identity":digest({"scope":self.freeze_hash,"runtime":self.runtime}),"scope_model_directory":str(self.freeze_dir),
            "model_hash":self.registry.digest(),"config_hash":digest(self.config),
            "true_evaluation_cap":self.limit,"runtime_hashes":self.runtime,"historical_freeze_runtime_hashes":self.historical_runtime,
            "source_hashes":{p.relative_to(ROOT).as_posix():sha(p) for p in sources}})
    def append(self,r):
        self.records.append(r)
        with (self.directory/"ledger.jsonl").open("a") as f:f.write(json.dumps(r,sort_keys=True)+"\n")
    def trace_for(self,key):
        return self.cache.get(key,(None,None))[1]
    def run(self,individual,purpose="candidate"):
        self.attempts+=1
        scenario={"blocks":[canonical_block(b) for b in individual.blocks],"mode":individual.mode,"initial_wait":individual.initial_wait,
            "suffix":canonical_block(individual.suffix) if individual.suffix else None,"bridge":individual.bridge,"budget":individual.budget.as_dict() if individual.budget else None,"backend_config":self.config}
        key=digest(scenario)
        base={"candidate_digest":key,"purpose":purpose,"parent_ids":list(individual.parent_ids),"mutation_operator":individual.operator,
              "method":self.method,"seed":self.seed,"true_evaluations":0,"new_true_evaluations":0,"charged_cycles":0,"reward_eligible":False,"point_hits":[]}
        try:
            if any(r.source_id or r.transaction_id is not None or r.burst_length != 1 or
                   r.write_data is not None or r.byte_enable is not None or r.beat_data or r.beat_byte_enable
                   for b in (*individual.blocks, *((individual.suffix,) if individual.suffix else ())) for r in b.requests):
                raise Unsupported("Ramulator request interface supports single-source single-beat addresses and directions")
            req,cycles=static_check(individual.blocks,individual.suffix,individual.mode,individual.initial_wait,individual.bridge,individual.budget,ramulator2_capability(),self.max_requests,self.horizon)
        except (Unsupported,BudgetExceeded,ValueError) as exc:
            r={**base,"status":"unsupported" if isinstance(exc,Unsupported) else "budget_exceeded" if isinstance(exc,BudgetExceeded) else "illegal","failure_reason":str(exc)};self.append(r);return r,None
        if key in self.cache:
            original,trace=self.cache[key];self.append({**base,"status":"duplicate","source_run":original["run_id"]})
            return {**original,"new_true_evaluations":0,"reward_eligible":False},trace
        if self.invocations>=self.limit:raise BudgetExceeded("shared v5 launch budget exhausted")
        self.invocations+=1;run_id=f"run-{self.invocations:04d}-{key[:10]}";folder=self.directory/run_id
        write(folder/"input.json",{"blocks":[b.as_dict() for b in individual.blocks],"mode":individual.mode,"initial_wait":individual.initial_wait,"suffix":individual.suffix.as_dict() if individual.suffix else None,"bridge":individual.bridge,"budget":individual.budget.as_dict() if individual.budget else None})
        write(folder/"scenario.json",scenario);session=None;trace=None;error=None;status="accepted";boundary=start_index=completion=None;bridge_plan=None;t=time.monotonic()
        try:
            session=BudgetSession(self.config,max_requests=req,max_workload_cycles=cycles)
            import _ddr_native
            native=Path(_ddr_native.__file__).resolve()
            expected_runtime=self.runtime.get(str(native))
            if expected_runtime is not None and expected_runtime!=sha(native):
                raise ValueError("native runtime differs from pinned scope-v2 source build")
            session.wait(individual.initial_wait)
            if individual.mode=="stream":session.stream(WorkloadIR("v5",individual.blocks))
            else:
                for b in individual.blocks:session.block(b)
            if individual.suffix is not None:
                if individual.bridge:
                    planned=plan(session.snapshot(),individual.suffix.precondition,session.backend.capability,individual.budget,context_requests=len(session.requests),suffix_requests=len(individual.suffix.requests),
                        protected_addresses=protected_request_addresses(individual.suffix,"ramulator2"))
                    session,planned=execute_plan(session,planned,individual.suffix.precondition,individual.budget,lambda:(_ for _ in ()).throw(Unsupported("implicit reset unsupported")))
                    bridge_plan=planned.as_dict()
                    if not planned.legal:raise IllegalCondition(planned.reason or planned.status)
                boundary=session.cycle;start_index=len(session.requests);session.block(individual.suffix)
            trace,completion=session.finish()
            self.runtime_workloads[key]=session.executed_workload()
            write(folder/"executable_workload.json",self.runtime_workloads[key].as_dict())
        except (Unsupported,BudgetExceeded,IllegalCondition,TimeoutError) as exc:
            status="unsupported" if isinstance(exc,Unsupported) else "budget_exceeded" if isinstance(exc,BudgetExceeded) else "timeout" if isinstance(exc,TimeoutError) else "illegal";error=str(exc)
        except Exception as exc:status="failure";error=repr(exc)
        if session is not None:session.save(folder);trace=session.trace()
        report=scope.evaluate(trace,self.model) if trace else None
        flags=correctness_flags(report,trace)
        if report is not None and status=="accepted":
            if flags["correctness_failure"]:status="correctness_failure";error="independent correctness failure"
            elif flags["observation_incomplete"]:status="observation_incomplete";error="required observation incomplete"
        r={**base,"run_id":run_id,"status":status,"failure_reason":error,"true_evaluations":1,"new_true_evaluations":1,
            "charged_cycles":self.horizon,"standalone_replay_cycles":self.horizon,"completion_cycles":completion,
            "request_count":len(session.requests) if session else 0,"wall_seconds":time.monotonic()-t,
            "reward_eligible":status=="accepted","trace_digest":trace.digest() if trace else None,"scope_evaluation":report,
            "point_hits":[{"point_id":b["id"],"hit":b["status"]=="hit","count":b["count"],"status":b["status"]} for b in report["bins"]] if report else [],
            "suffix_boundary_cycle":boundary,"suffix_request_start":start_index,"bridge_plan":bridge_plan,"correctness_flags":flags}
        write(folder/"result.json",r);self.append(r);self.cache[key]=(r,trace);return r,trace
    def summary(self):
        return {"true_evaluations":self.invocations,"charged_cycles":self.invocations*self.horizon,"wall_seconds":time.monotonic()-self.started,
            "statuses":dict(Counter(r["status"] for r in self.records)),"duplicates":sum(r["status"]=="duplicate" for r in self.records),
            "request_count":sum(r.get("request_count",0) for r in self.records if r.get("new_true_evaluations")),
            "completion_cycles_sum":sum(r.get("completion_cycles") or 0 for r in self.records if r.get("new_true_evaluations")),
            "correctness":{k:sum(r.get("correctness_flags",{}).get(k,0) for r in self.records if r.get("new_true_evaluations")) for k in correctness_flags(None)},
            "static_rejections":sum(r["status"] in {"illegal","unsupported","budget_exceeded"} and not r.get("new_true_evaluations") for r in self.records)}


def correctness_flags(report,trace=None):
    from ..coverage_model import correctness_failed
    c=(report or {}).get("correctness",{});data=c.get("data",{})
    timing=bool(c.get("existing_timing_subset",{}).get("status")=="fail" or c.get("scope_timing",{}).get("violations"))
    reads={e.payload["request_id"] for e in trace.events if e.kind=="request" and e.payload.get("op")=="READ"} if trace else set()
    return {"correctness_failure":bool(report and correctness_failed(report)),
        "observation_incomplete":bool(report and report.get("evaluation_status")!="complete"),
        "data_mismatch":data.get("status")=="fail", "timing_violation":timing,
        "checked_read_events":int(data.get("checked_responses",0)),
        "data_check_exercised":data.get("status") in {"pass","fail"},
        "unchecked_read":sum(e.kind=="completed" and e.payload.get("request_id") in reads and e.payload.get("checked")!=1 for e in trace.events) if trace else 0,
        "data_oracle_unobservable":data.get("status")=="not_observable"}


@dataclass
class Member:
    individual: Individual
    record: dict
    hits: frozenset
    tokens: frozenset
    cell: tuple
    objectives: tuple=(0.,0.,0.)


class DiverseArchive:
    """Coverage/transition-preserving archive with multiobjective parent selection.

    Each member's own family coverage/rarity competes with trace novelty and
    completion/request cost. Global discoveries allocate operator work.
    """
    def __init__(self,items,capacity=12,cell_capacity=2,multiobjective=True,cycle_scale=96000,request_scale=256):
        self.items={i["id"]:i for i in items};self.family_sizes=Counter(i["family"] for i in items)
        self.capacity=capacity;self.cell_capacity=cell_capacity;self.multiobjective=multiobjective
        self.cycle_scale=cycle_scale;self.request_scale=request_scale
        self.entries=[];self.frequency=Counter();self.tokens=Counter();self.evictions=0;self.updates=0;self.seen=set()
    def score(self,m):
        family=sum(1/self.family_sizes[self.items[h]["family"]] for h in m.hits)/max(1,len(self.family_sizes))
        rare=sum(1/math.sqrt(max(1,self.frequency[h]))/self.family_sizes[self.items[h]["family"]] for h in m.hits)/max(1,len(self.family_sizes))
        novelty=sum(1/math.sqrt(max(1,self.tokens[t])) for t in m.tokens)/max(1,len(m.tokens))
        r=m.record;cost=.6875*(r["completion_cycles"]/self.cycle_scale)+.3125*r["request_count"]/self.request_scale
        return (0.5*family+0.5*rare,novelty,-cost)
    def insert(self,m):
        key=m.record["candidate_digest"]
        if key in self.seen:return "duplicate"
        self.seen.add(key);self.frequency.update(m.hits);self.tokens.update(m.tokens)
        for entry in [*self.entries,m]:entry.objectives=self.score(entry)
        self.entries.append(m);self.updates+=1
        if self.capacity is None:
            self.prune()
            return "retained" if m in self.entries else "evicted"
        while len(self.entries)>self.capacity or any(n>self.cell_capacity for n in Counter(e.cell for e in self.entries).values()):
            cells=Counter(e.cell for e in self.entries);over=[e for e in self.entries if cells[e.cell]>self.cell_capacity]
            candidates=over or list(self.entries)
            counts=Counter(h for e in self.entries for h in e.hits)
            distances=crowding_distances(self.entries)
            def rank(e):
                unique=sum(1/self.family_sizes[self.items[h]["family"]] for h in e.hits if counts[h]==1)
                dominated=sum(epsilon_dominates(other.objectives,e.objectives,epsilon=(.005,)*3) for other in self.entries if other is not e)
                if not self.multiobjective:return (e.objectives[0],e.record["candidate_digest"])
                return (unique,-dominated,1/cells[e.cell],distances[e.record["candidate_digest"]],e.record["candidate_digest"])
            victim=min(candidates,key=rank);self.entries.remove(victim);self.evictions+=1
        return "retained" if m in self.entries else "evicted"
    def prune(self):
        for entry in list(self.entries):
            others=[e for e in self.entries if e is not entry]
            if not others:continue
            covered=set().union(*(e.hits for e in others))
            tokens=set().union(*(e.tokens for e in others))
            better=any(epsilon_dominates(e.objectives,entry.objectives,epsilon=(.005,)*3) or
                (e.objectives==entry.objectives and
                 (e.record["request_count"],e.record["candidate_digest"]) <
                 (entry.record["request_count"],entry.record["candidate_digest"])) for e in others)
            if entry.hits<=covered and entry.tokens<=tokens and better:
                self.entries.remove(entry);self.evictions+=1
    def replace_parents(self, parents, child):
        if child not in self.entries:self.entries.append(child)
        for parent in parents:
            if parent not in self.entries or parent is child:continue
            others=[e for e in self.entries if e is not parent]
            if parent.hits<=set().union(*(e.hits for e in others)) and parent.tokens<=set().union(*(e.tokens for e in others)):
                self.entries.remove(parent);self.evictions+=1
    def parent(self,rng,eligible=None):
        entries=self.entries if eligible is None else eligible
        if not entries:raise ValueError("no accepted parent")
        if not self.multiobjective:return max(rng.choices(entries,k=2),key=lambda e:e.objectives[0])
        cells=Counter(e.cell for e in entries)
        families=Counter(self.items[h]["family"] for e in entries for h in e.hits)
        weights=[(1/cells[e.cell])*(1+sum(1/max(1,families[self.items[h]["family"]]) for h in e.hits)) for e in entries]
        pair=rng.choices(entries,weights=weights,k=2)
        if epsilon_dominates(pair[0].objectives,pair[1].objectives,epsilon=(.005,)*3):return pair[0]
        if epsilon_dominates(pair[1].objectives,pair[0].objectives,epsilon=(.005,)*3):return pair[1]
        distances=crowding_distances(entries)
        best=max(distances[e.record["candidate_digest"]] for e in pair)
        return rng.choice([e for e in pair if distances[e.record["candidate_digest"]]==best])


class HSchedulerPolicy:
    """Paper §3.2/3.3: priority rounds and origin-dependent mutation energy.

    DDR request edits and numerical energy parameters
    are adaptations; this is not RFUZZ bit-level reproduction.
    """
    KINDS=("address","direction","gap","insert","delete","request_features")
    def __init__(self,rng,denominator=143,parameters=None):
        self.rng=rng;self.seeds=[];self.events=[]
        self.denominator=denominator
        self.parameters={"energy_min":1,"energy_max":4,"n_min":1,"n_max":8,"c1":.5,"c2":.5,
                         "default_deterministic":4,"default_havoc":4,**(parameters or {})}
        self.round_seen=set();self.round=0;self.active=None;self.pending=[];self.origin={};self.cursors=Counter()
        self.last_allocation={};self.last_mutation={}
    def add_seed(self,member):
        key=member.record["candidate_digest"]
        if key not in {x.record["candidate_digest"] for x in self.seeds}:
            self.seeds.append(member)
            self.origin.setdefault(key,"initial")
    def select(self):
        if not self.seeds:raise ValueError("HScheduler has no accepted seed")
        if self.active is not None and self.pending:return self.active
        candidates=[m for m in self.seeds if m.record["candidate_digest"] not in self.round_seen]
        if not candidates:
            self.round+=1;self.round_seen.clear();candidates=list(self.seeds)
        chosen=min(candidates,key=lambda m:(-len(m.hits),m.record.get("wall_seconds",math.inf),m.record["candidate_digest"]))
        key=chosen.record["candidate_digest"];self.round_seen.add(key);p=self.parameters
        energy=len(chosen.hits)/self.denominator*(p["energy_max"]-p["energy_min"])+p["energy_min"]
        nd,nh=p["default_deterministic"],p["default_havoc"]
        if self.origin[key]=="deterministic":
            nd=max(1,int(p["c1"]*energy+p["n_min"]))
            nh=max(1,int(p["n_max"]-p["c2"]*energy))
        self.pending=["deterministic"]*nd+["havoc"]*nh;self.active=chosen
        self.last_allocation={"round":self.round,"energy":energy,"deterministic":nd,"havoc":nh,"parent_origin":self.origin[key]}
        return chosen
    def note_selected(self,parent):
        parent.record["selected_count"]=int(parent.record.get("selected_count",0))+1
    def mutation_kind(self,parent):
        origin=self.pending.pop(0);key=parent.record["candidate_digest"];cursor=self.cursors[key];self.cursors[key]+=1
        if origin=="deterministic":
            kind=("address","direction","gap")[cursor%3]
        else:
            kind=self.rng.choice(self.KINDS)
        self.last_mutation={"origin":origin,"cursor":cursor,**self.last_allocation}
        self.last_mutation["kind_selection"]="deterministic_schedule" if origin=="deterministic" else "uniform_random"
        return kind
    def update(self,parent,kind,child):
        key=parent.record["candidate_digest"];hits=set(child.hits) if child else set()
        local_new=hits-set(parent.hits);global_new=hits-set().union(*(m.hits for m in self.seeds))
        useful=bool(local_new or global_new)
        event={"parent":key,"mutation_kind":kind,"local_new":sorted(local_new),"global_new":sorted(global_new),"useful":useful,**self.last_mutation}
        self.events.append(event)
        if child and global_new:
            self.origin[child.record["candidate_digest"]]=self.last_mutation["origin"];self.add_seed(child)
        return event


def member(individual,r,trace):
    hits=frozenset(h["point_id"] for h in r["point_hits"] if h["hit"]);tokens=frozenset(transition_tokens(trace))
    refresh=sum(e.kind=="REF" for e in trace.events)
    cas=[c for c in _command_events(trace) if c["cmd"] in CAS_COMMANDS]
    changes=sum(a["cmd"].startswith("RD")!=b["cmd"].startswith("RD") for a,b in zip(cas,cas[1:]))
    cell=(min(3,refresh),min(3,changes//4),min(3,r["request_count"]//32))
    return Member(individual,r,hits,tokens,cell)


def suffix_blocks(value):
    return value.blocks if isinstance(value,WorkloadIR) else (value,) if value is not None else ()


def suffix_program(value):
    if not isinstance(value,WorkloadIR):return value
    return evolution_block(Individual(value.blocks,boundary_waits=tuple(value.metadata.get("block_boundary_waits_ck",()))))


def conditioned_suffix(value, precondition):
    if isinstance(value,WorkloadIR):
        return replace(value,blocks=(replace(value.blocks[0],precondition=precondition),*value.blocks[1:]))
    return replace(value,precondition=precondition)


def requests(ind):return tuple(r for b in (*ind.blocks,*suffix_blocks(ind.suffix)) for r in b.requests)


def reusable_boundary_waits(runtime, trace):
    """Carry an absolute entry's observed wait into a new local context.

    Exact standalone replay retains the original absolute schedule. Descendants
    use the measured drained interval and undergo ordinary behavior validation.
    """
    waits=list(runtime.metadata.get("block_boundary_waits_ck",(0,)*(len(runtime.blocks)-1)))
    absolute=runtime.metadata.get("block_boundary_not_before_ck",{})
    if not absolute:return tuple(waits)
    markers={m["boundary_id"]:m for m in trace.metadata.get("native_block_boundaries",())}
    for key in absolute:
        index=int(key)
        if index not in markers:raise ValueError("absolute boundary reuse requires its observed drain/release")
        marker=markers[index]
        waits[index]=max(waits[index],marker["release_cycle"]-marker["drained_cycle"])
    return tuple(waits)


def evolution_block(ind, runtime=None, *, preserve_boundaries=False):
    """Keep the actual context, suffix and dependency offsets in descendants."""
    from .request_features import dependency_groups, slice_requests
    parts = runtime.blocks if runtime is not None else (*ind.blocks,*suffix_blocks(ind.suffix))
    waits=runtime.metadata.get("block_boundary_waits_ck",()) if runtime is not None else (
        *(ind.boundary_waits or (0,)*(len(ind.blocks)-1)),
        *((0,*ind.suffix.metadata.get("block_boundary_waits_ck",(0,)*(len(ind.suffix.blocks)-1))) if isinstance(ind.suffix,WorkloadIR) else (0,) if ind.suffix else ()))
    if len(parts) == 1:
        return slice_requests(parts[0]) if parts[0].timing.inter_request_gap or parts[0].timing.tail_gap else parts[0]
    from .relations import explicit_program
    req, groups, edit_groups, relations = [], [], [], []
    maintenance=[];resets=[]
    for part_index,part in enumerate(parts):
        offset=len(req)
        resets.extend(offset+p for p in part.metadata.get("reset_after_requests",()))
        rename={r.label:f"part{part_index}-{r.label}" for r in part.requests if r.label}
        maintenance.extend({**a,"after_request":rename[a["after_request"]]} for a in part.metadata.get("maintenance_actions",()))
        for i,r in enumerate(part.requests):
            gap=part.timing.tail_gap if i==len(part.requests)-1 and part.timing.tail_gap else part.timing.inter_request_gap if r.gap is None else r.gap
            req.append(replace(r,label=rename[r.label] if r.label else f"part{part_index}-r{i}",dependencies=tuple((rename[label],event) for label,event in r.dependencies),gap=gap))
        groups.extend([[i+offset for i in g] for g in part.metadata.get("data_dependencies",())])
        edit_groups.extend([[rename[x] for x in g] for g in part.metadata.get("request_groups",())])
        relations.extend([{**x,"left":rename[x["left"]],"right":rename[x["right"]]} for x in part.metadata.get("request_relations",())])
        if offset and not preserve_boundaries:
            if part_index<=len(waits):req[offset-1]=replace(req[offset-1],gap=(req[offset-1].gap or 0)+waits[part_index-1])
    boundaries=[]
    if preserve_boundaries and (ind.mode=="blocks" or ind.suffix is not None or
            runtime is not None and runtime.metadata.get("drain_block_boundaries")):
        count=0
        for index,part in enumerate(parts[:-1]):
            count+=len(part.requests)
            boundaries.append({"request_index":count,"wait_ck":waits[index] if index<len(waits) else 0})
    return explicit_program(req,name="composed-parent",metadata={"data_dependencies":groups,"request_groups":edit_groups,"request_relations":relations,
        **({"maintenance_actions":maintenance} if maintenance else {}),
        **({"reset_after_requests":resets} if any("reset_after_requests" in p.metadata for p in parts) else {}),
        **({"block_boundaries":boundaries} if boundaries else {})})


def shorter_block(parent, minimum=1):
    """Delete a dependency-safe interval; accept it only after real execution."""
    from .request_features import dependency_groups, slice_requests
    n = len(parent.requests)
    cuts = [i for i in range(minimum, n) if not any(g[0] < i <= g[-1] for g in dependency_groups(parent))]
    if not cuts:
        return None
    cut = min(cuts, key=lambda i: (abs(i-n//2), i))
    return slice_requests(parent, 0, cut)


def compression_candidates(individual, operator, minimum=1, quantum=1):
    """Propose dependency-safe tail deletion, shorter waits or one fewer reset."""
    from .llm_proposals import request_program_workload
    from .relations import _persist, relation_program
    parent=evolution_block(individual,preserve_boundaries=True)
    workload=request_program_workload(parent,individual.initial_wait)
    base=replace(individual,blocks=workload.blocks,suffix=None,bridge=False,budget=None,reference_entry_policy="drained",
        mode="blocks" if workload.metadata["drain_block_boundaries"] else "stream",
        boundary_waits=tuple(workload.metadata["block_boundary_waits_ck"]))
    candidates=[]
    if operator=="contraction":
        prefix=sum(len(b.requests) for b in base.blocks[:-1])
        shorter=shorter_block(base.blocks[-1],max(1,minimum-prefix))
        if shorter is not None:
            candidates.append(("tail",replace(base,blocks=(*base.blocks[:-1],shorter)),()))
    elif operator=="shrink":
        def half(value):return (value//(2*quantum))*quantum
        blocks=[]
        for b in base.blocks:
            requests=tuple(replace(r,gap=half(r.gap or 0),
                arrival_cycle=half(r.arrival_cycle) if r.arrival_cycle is not None else None) for r in b.requests)
            blocks.append(_persist(b,replace(relation_program(b),request_gaps=tuple(r.gap for r in requests)),requests))
        blocks=tuple(blocks)
        child=replace(base,blocks=blocks,initial_wait=half(base.initial_wait),
            boundary_waits=tuple(half(w) for w in base.boundary_waits))
        if child!=base:candidates.append(("waits",child,()))
        ordinal=0
        for index,b in enumerate(base.blocks):
            positions=b.metadata.get("reset_after_requests",())
            for local,position in enumerate(positions):
                ordinal+=1
                edited=replace(b,metadata={**b.metadata,"reset_after_requests":[p for j,p in enumerate(positions) if j!=local]})
                candidates.append((f"reset-{ordinal}",replace(base,blocks=(*base.blocks[:index],edited,*base.blocks[index+1:])),(ordinal,)))
    return candidates


def compression_contract(contract, removed_resets):
    """Project service epochs after deleting reset boundaries."""
    if not contract or not removed_resets:return contract
    return {**contract,"services":[[*s[:6],s[6]-sum(p<=s[6] for p in removed_resets)]
        for s in contract["services"]]}


def h_scheduler_mutation(parent,kind,rng,settings,max_requests,history=None):
    """Request-level HScheduler mutation kinds; no command repair or hidden oracle."""
    req=list(parent.individual.blocks[0].requests);s=settings["sampling"]
    if kind=="request_features":
        from .request_features import mutate
        return mutate(block(req,"hscheduler_features"),rng,settings.get("request_features"))
    if not req:req=[RequestSpec("READ",encode(0,0,0))]
    history=history or {}
    if history.get("origin")=="deterministic":
        cursor=history["cursor"];i=(cursor//3)%len(req);r=req[i];bank,row,col=decode(r.address)
        if kind=="address":req[i]=replace(r,address=encode(bank,(row+1+cursor//(3*len(req)))%s["rows"],col))
        elif kind=="direction":req[i]=direction(r,"WRITE" if r.op=="READ" else "READ")
        else:req[i]=replace(r,gap=(0,4,64,settings["sampling"]["gap_scales"][-1])[(cursor//3)%4])
        return block(req,"hscheduler_deterministic")
    i=rng.randrange(len(req));r=req[i];bank,row,col=decode(r.address)
    if kind=="address":req[i]=replace(r,address=encode(rng.randrange(s["banks"]),rng.randrange(s["rows"]),col))
    elif kind=="direction":req[i]=direction(r,"WRITE" if r.op=="READ" else "READ")
    elif kind=="gap":req[i]=replace(r,gap=rng.choice((0,4,64,settings["sampling"]["gap_scales"][-1])))
    elif kind=="insert" and len(req)<max_requests:req.insert(rng.randrange(len(req)+1),RequestSpec(rng.choice(("READ","WRITE")),encode(bank,row,col),gap=rng.choice((0,4,64))))
    elif kind=="delete" and len(req)>8:req.pop(i)
    return block(req,"hscheduler_child")


class Search:
    def __init__(self,variant,seed,out,limit=None,protocol_path=None,scope_freeze=None,initial_count=None,evaluator_factory=None,initial_pool_path=None):
        if variant not in (*VARIANTS,*BASELINES,*DEVELOPMENT_ROUTES):raise ValueError(variant)
        self.variant=variant;self.seed=seed;self.out=Path(out);self.protocol_path=Path(protocol_path or os.environ.get("DDRCTRL_PROTOCOL", PROTOCOL));self.scope_freeze=scope_freeze or os.environ.get("DDRCTRL_SCOPE_FREEZE")
        self.initial_pool_path=Path(initial_pool_path) if initial_pool_path else None
        if self.initial_pool_path and variant not in VARIANTS:
            raise ValueError("saved initialization is supported by the main method and its ablations")
        self.evaluator_factory=evaluator_factory or SearchEvaluator
        self.e=self.evaluator_factory(variant,seed,out,limit=limit,protocol_path=self.protocol_path,scope_freeze=self.scope_freeze);self.rng=stream_rng(seed,"v5")
        # Keep initialization and each operator reproducible when another
        # operator changes how many random draws it needs. Baselines retain
        # their own existing random streams.
        self.initial_rng=stream_rng(seed,"v5") if variant in VARIANTS else self.rng
        self.allocation_rng=stream_rng(seed,"operator-allocation") if variant in VARIANTS else self.rng
        self.operator_rngs={name:stream_rng(seed,"operator-"+name) for name in OPERATORS} if variant in VARIANTS else {}
        self.platform=getattr(self.e,"platform","ramulator2")
        self.capability=getattr(self.e,"capability",ramulator2_capability())
        self.bank_count=getattr(self.e,"bank_count",16)
        self.cost_window=getattr(self.e,"cost_window",self.e.horizon)
        peer_settings_source=self.e.protocol.get("peer_method_settings_source",{})
        if self.protocol_path.resolve()==FORMAL_PROTOCOL.resolve():
            if not peer_settings_source.get("path") or not peer_settings_source.get("sha256"):
                raise ValueError("formal protocol must pin the peer method settings source")
            settings_path=ROOT/peer_settings_source["path"]
            if sha(settings_path)!=peer_settings_source["sha256"]:
                raise ValueError("peer method settings source differs from the formal protocol")
        else:
            settings_path=ROOT/"configs/baselines.json"
        settings_document=json.loads(settings_path.read_text())
        settings=settings_document["reference_methods"]
        self.settings=json.loads(json.dumps(settings));self.settings["initialization"]["count"]=int(initial_count or self.e.protocol["search"]["initial_candidates"])
        for section, values in self.e.protocol.get("peer_method_overrides",{}).get(variant,{}).items():
            if section not in self.settings or not isinstance(values,dict):
                raise ValueError(f"invalid peer method override: {variant}/{section}")
            self.settings[section].update(values)
        self.settings["initialization"]["count"]=native_initial_count(
            variant,self.settings["initialization"]["count"],
            self.settings["mab"]["arms"] if variant=="MABFuzzStyleDDR" else 0)
        self.settings["sampling"]["lengths"]=[8,16,32,64,128,192,256];self.settings["mutation"]["max_requests"]=256
        self.settings["sampling"]["banks"]=self.bank_count
        self.settings["sampling"]["lengths"]=[n for n in self.settings["sampling"]["lengths"] if n<=self.e.max_requests]
        if not self.settings["sampling"]["lengths"]:self.settings["sampling"]["lengths"]=[self.e.max_requests]
        self.settings["mutation"]["max_requests"]=self.e.max_requests
        from .request_features import limits
        from ..ramulator_backend import RamulatorBackend
        self.timing=self.e.timing if hasattr(self.e,"timing") else RamulatorBackend(self.e.config).timings
        self.feature_limits=limits(self.platform,self.e.config)
        self.feature_limits["refresh_period_ck"]=self.timing.get("nREFI",0)
        self.feature_limits["traffic_window_ck"]=self.e.horizon
        self.settings["request_features"]=self.feature_limits
        if self.protocol_path.resolve()==FORMAL_PROTOCOL.resolve():
            manifest_path=self.e.directory/"manifest.json"
            manifest=json.loads(manifest_path.read_text())
            manifest.update({"peer_method_settings_source":str(settings_path.relative_to(ROOT)),
                             "peer_method_settings_sha256":sha(settings_path),
                             "peer_method_settings":self.settings})
            write(manifest_path,manifest)
        self.archive=DiverseArchive(self.e.model["items"],None if variant in VARIANTS else self.e.protocol["archive"].get("capacity") or 12,self.e.protocol["archive"].get("cell_capacity") or 2,variant not in {"no_mo", "Spec2CovStyleDDR", "VerilogReaderStyleDDR"})
        self.archive.cycle_scale=self.cost_window;self.archive.request_scale=self.e.max_requests
        self.covered=set();self.observed_tokens=set();self.events=[];self.curve=[];self.counts=Counter();self.contractions=[];self.replays={};self.failure_candidates=[]
        self.operator_stats={k:{"attempts":0,"launches":0,"gain":0.,"charged_cycles":0,"wall_seconds":0.} for k in OPERATORS}
        self.operator_events=[];self.bridge_reference_reuses=0;self.bridge_skips=Counter()
        self.composition_attempts=set();self.composition_references={};self.composition_events=[];self.shrink_events=[]
        self.replacements=[]
        self.corpus=CoverageCorpus();self.mab=MABScheduler(self.settings,seed) if variant=="MABFuzzStyleDDR" else None
        self.hscheduler=HSchedulerPolicy(self.rng,len(self.e.model["items"]),self.e.protocol.get("hscheduler")) if variant=="HSchedulerStyleDDR" else None
        self.hselected=Counter()
        self.genetic = (GeneticPopulation(self.settings["initialization"]["count"], variant=="NSGAII",
                        self.rng, self.settings,
                        self.e.protocol.get("genetic_baselines", {}).get("crossover_probability", 0.9))
                        if variant in {"NSGAII", "SingleObjectiveGA"} else None)
        self.llm_client=None
        self.llm_enabled = (variant in {"R2","R3"} or
            variant in {*VARIANTS, "Spec2CovStyleDDR", "VerilogReaderStyleDDR", "LLMDirect", "LLMFeedback"} and variant!="no_llm"
            and os.environ.get("DDRCTRL_LLM", "0") == "1")
        self.initial_evaluated_count=0
        if self.llm_enabled:
            from .llm_proposals import DDRProposalClient
            self.llm_client=DDRProposalClient()
        self.llm_records=[]
        self.llm_execution_history=[]
        self.proposal_rejections=[]
        self.initial_evaluated_count=0
        self.llm_tokens=Counter()
        self.llm_latency=0.0
        self.llm_adaptive_index=0
        self.revision_counts=Counter()
        self.revision_depth={}
        self.program_errors=[]
        self.exploration_memory=[]
        self.exploration_goals={}
        from .llm_peers import LLMPeerPolicy
        self.peer_policy = (LLMPeerPolicy(variant, self.llm_client, self.record_call, platform=self.platform)
                            if variant in {"Spec2CovStyleDDR", "VerilogReaderStyleDDR"} else None)
        if self.peer_policy is not None and not self.llm_enabled:
            raise ValueError("LLM peers require real LLM calls; template fallback is not a peer")
        if variant in {"LLMDirect", "LLMFeedback"} and not self.llm_enabled:
            raise ValueError(f"{variant} requires LLM calls (--llm)")
    def record_call(self,call):
        self.llm_latency += float(call.get("latency_seconds",0))
        for key,value in (call.get("usage") or {}).items():
            if isinstance(value,int):self.llm_tokens[key]+=value
        self.llm_records.append({"call":call})
    def llm_budget_reason(self):
        # LLM calls are accounted as cost evidence but do not impose a
        # second search budget. The evaluator's real-launch cap is the sole
        # experiment stop condition; invalid proposals still stop through the
        # existing stalled-attempt bound.
        return None
    def restore_direct(self):
        """Continue a saved static-context direct generator using its execution ledger."""
        if self.variant != "LLMDirect" or not hasattr(self.e, "local"):
            raise ValueError("saved continuation supports platform LLMDirect only")
        saved = json.loads((self.e.directory/"summary.json").read_text())
        if (saved["evaluation_identity"] != self.e.freeze_hash or
                saved["protocol_hash"] != sha(self.protocol_path)):
            raise ValueError("saved direct search has a different evaluator or protocol")
        feedback_fields = {"functional_points", "covered_ids", "recent_execution_outcomes", "executed_examples", "execution_history"}
        if any(feedback_fields.intersection(call.get("prompt") or {}) for call in saved["llm_proposals"]):
            raise ValueError("saved direct search used execution or coverage feedback")
        e, local = self.e, self.e.local
        e.records = [json.loads(line) for line in (e.directory/"shared_search_ledger.jsonl").read_text().splitlines()]
        local.records = [json.loads(line) for line in local.ledger.read_text().splitlines()]
        if len(e.records) != len(local.records):
            raise ValueError("saved ledgers have different attempt counts")
        local.attempts = len(local.records)
        local.launched = sum(r.get("launches", 0) for r in local.records)
        if local.launched != saved["search_accounting"]["true_evaluations"] or local.launched >= e.limit:
            raise ValueError("saved direct launch count is not an incomplete search")
        for attr, field in (("charged_cycles", "charged_cycles"),
                ("base_payload_cycles", "base_payload_cycles"),
                ("reset_calibration_cycles", "reset_calibration_cycles"),
                ("measurement_overhead_cycles", "measurement_rounding_cycles"),
                ("total_run_time", "resource_wall_seconds")):
            setattr(local, attr, sum(r.get(field, 0) for r in local.records if r.get("launches")))
        local.parent_count = sum(len(r.get("parent_ids", [])) for r in local.records)
        local.operator_counts = Counter(r.get("proposal_operator", "initial") for r in local.records)
        local.operator_launches = Counter(r.get("proposal_operator", "initial") for r in local.records if r.get("launches"))
        from ..ir import WorkloadIR
        from .platform_search import semantic_candidate_digest
        for raw, record in zip(local.records, e.records):
            if raw.get("candidate_digest") != record.get("candidate_digest"):
                raise ValueError("saved candidate identities differ across ledgers")
            if not raw.get("launches"):
                continue
            key = raw["candidate_digest"]
            local.seen_candidates[key] = raw["candidate_id"]
            e.cache[key] = (record, None)
            if record["status"] != "accepted":
                continue
            folder = e.directory/record["run_id"]
            workload = WorkloadIR.from_dict(json.loads((folder/"input.json").read_text())["workload"])
            executable = WorkloadIR.from_dict(json.loads((folder/"executable_workload.json").read_text()))
            candidate_key = semantic_candidate_digest(workload)
            e.replay_index[candidate_key] = {"workload": executable}
            local.runtime_workloads[key] = executable
            ind = Individual(workload.blocks, mode="stream",
                initial_wait=workload.metadata.get("initial_delay_cycles", 0), operator="llm_direct")
            self.replays[key] = (ind, record)
            local.covered.update(h["point_id"] for h in record["point_hits"] if h["hit"])
        self.covered = set(saved["public_union"])
        if local.covered != self.covered:
            raise ValueError("saved coverage does not match accepted ledger evidence")
        self.events = json.loads((e.directory/"method_events.json").read_text())
        self.curve = json.loads((e.directory/"coverage_curve.json").read_text())
        self.counts = Counter(saved["operators"])
        self.llm_records = saved["llm_proposals"]
        self.llm_tokens = Counter(saved["llm_token_usage"])
        self.llm_latency = saved["llm_total_latency_seconds"]
        self.proposal_rejections = saved["proposal_rejections"]
        self.previous_suite_replays = [*saved.get("previous_suite_replay_accounting", []),
            {k: v for k, v in saved["suite_accounting"].items() if k != "coverage_curve"}]
        e.started = time.monotonic() - saved["search_accounting"]["wall_seconds"]
        self.resumed_attempts = len(self.llm_records)
        return local.launched
    def public_feedback(self):
        return {"public_scope":[{"id":i["id"],"family":i["family"]} for i in self.e.model["items"]],
                "covered_public_ids":sorted(self.covered),"uncovered_public_count":len(self.e.model["items"])-len(self.covered),
                "family_counts":dict(Counter(self.archive.items[p]["family"] for p in self.covered)),
                "platform":self.platform,"bank_count":self.bank_count,
                "request_feature_schema":feature_schema(getattr(self,"feature_limits",{"sources":1,"burst_lengths":[1]})),
                "recent_execution_outcomes":[{"status":r["status"],"request_count":r.get("request_count"),
                    "reason":r.get("reason"),
                    "completion_cycles":r.get("completion_cycles"),"correctness_flags":r.get("correctness_flags",{})}
                    for r in self.e.records if r.get("new_true_evaluations")][-6:],
                "execution_limits":{"max_requests":self.e.max_requests,"observation_cycles":self.e.horizon,"max_total_gap_ck":min(85000,int(.85*self.e.horizon))}}
    def llm_execution_feedback(self):
        """Return only this baseline's executed inputs and measured outcomes."""
        return list(self.llm_execution_history[-1:])
    def record_llm_execution(self, proposal, block, record, trace):
        if not record.get("new_true_evaluations"):
            return
        feedback=execution_feedback(trace,block,record)
        self.llm_execution_history[:]=[{"program":json.loads(json.dumps(proposal)),
            "status":record["status"],
            "coverage":{"test_hit_count":sum(bool(h["hit"]) for h in record.get("point_hits",[])),
                        "new_hit_count":len(record.get("discovery_new_public_ids",[]))},
            "execution":{k:feedback[k] for k in ("correctness","summary","activity","read_outcomes",
                "input_timing","command_history","refresh_windows","events")}}]
    def peer_proposal(self):
        from .llm_peers import compile_proposal
        event={"operator":self.variant,"feedback_public_count":len(self.covered)}
        before=set(self.covered)
        try:
            feedback=self.public_feedback()
            proposal=self.peer_policy.next_proposal(feedback,self.e.max_requests)
            event["proposal"]=proposal
            candidate=compile_proposal(proposal,self.rng.randrange(1<<30),self.e.max_requests,"peer",bank_count=self.bank_count,feature_limits=self.feature_limits,independent_defaults=True)
            r,t=self.observe(Individual((candidate,),mode="stream",operator=self.variant),"peer_proposal")
            event.update(status=self.e.records[-1]["status"],candidate_digest=r["candidate_digest"],new_public_ids=sorted(self.covered-before))
        except BudgetExceeded:
            raise
        except Exception as exc:
            event.update(status="proposal_rejected",reason=repr(exc),new_public_ids=[])
            self.proposal_rejections.append(dict(event))
        self.peer_policy.feedback(event)
        self.peer_policy.events.append(event)
        return event
    def observe(self,ind,purpose="candidate"):
        r,trace=self.e.run(ind,purpose);launched=r["new_true_evaluations"]
        if launched and r["status"]=="correctness_failure":
            self.failure_candidates.append({"candidate_digest":r["candidate_digest"],"run_id":r.get("run_id"),
                "trace_digest":r.get("trace_digest"),"correctness_flags":r.get("correctness_flags"),
                "input":{"blocks":[b.as_dict() for b in ind.blocks],"mode":ind.mode,"initial_wait":ind.initial_wait,
                    "suffix":ind.suffix.as_dict() if ind.suffix else None,"bridge":ind.bridge,
                    "budget":ind.budget.as_dict() if ind.budget else None,"boundary_waits":list(ind.boundary_waits)}})
        latest=self.e.records[-1];new=set();action="not_inserted"
        if launched and r["status"]=="accepted":
            if self.variant in GENERIC_BASELINES:
                hits={h["point_id"] for h in r["point_hits"] if h["hit"]}
                new=hits-self.covered;self.covered.update(hits)
                r["discovery_new_public_ids"]=sorted(new)
            else:
                m=member(ind,r,trace);new=set(m.hits)-self.covered
                runtime=getattr(getattr(self.e,"local",self.e),"runtime_workloads",{}).get(r["candidate_digest"])
                # Preserve generated bridge requests and the suffix as reusable
                # request material. Exact final replay still uses the original IR.
                if runtime is not None and len(runtime.blocks)>1 and self.variant in VARIANTS:
                    m.individual=replace(ind,blocks=runtime.blocks,mode="blocks",suffix=None,bridge=False,budget=None,reference_entry_policy="drained",
                        boundary_waits=reusable_boundary_waits(runtime,trace))
                r["discovery_new_public_ids"]=sorted(new);r["discovery_new_transition_count"]=len(m.tokens-self.observed_tokens)
                self.observed_tokens.update(m.tokens);self.covered.update(m.hits);action=self.archive.insert(m)
            self.replays[r["candidate_digest"]]=(ind,r)
        elif launched and trace is not None and self.exploration_enabled():
            # Failed/over-budget inputs remain diagnostic material for repair;
            # archive admission and covered points still require acceptance.
            self.replays[r["candidate_digest"]]=(ind,r)
        event={"operator":ind.operator,"candidate_digest":r["candidate_digest"],"purpose":purpose,"status":latest["status"],"launches":launched,"new_points":sorted(new),"archive_action":action,"archive_size":len(self.archive.entries),"parents":ind.parent_ids,"bridge_plan":r.get("bridge_plan"),"mutation_action":ind.blocks[0].metadata.get("last_relation_mutation")}
        self.events.append(event);self.counts[ind.operator]+=launched
        family_union=Counter(self.archive.items[p]["family"] for p in self.covered if p in self.archive.items)
        self.curve.append({"launches":self.e.invocations,"charged_cycles":sum(r.get("charged_cycles",0) for r in self.e.records),
                           "public_union":len(self.covered),"family_coverage":dict(family_union),
                           "wall_seconds":time.monotonic()-self.e.started,"candidate_digest":r["candidate_digest"],"status":latest["status"],
                           "archive_size":len(self.archive.entries),"archive_cells":len({entry.cell for entry in self.archive.entries}),"archive_evictions":self.archive.evictions})
        return r,trace

    def accept_replacement(self, parents, record, trace, behavior_preserved):
        target=set().union(*(p.hits for p in parents))
        hits={h["point_id"] for h in record.get("point_hits",[]) if h["hit"]}
        parent_cost=sum(p.record["standalone_replay_cycles"] for p in parents)
        child_cost=record.get("standalone_replay_cycles",parent_cost)
        result={"parents":sorted(p.record["candidate_digest"] for p in parents),"child":record["candidate_digest"],
            "missing_ids":sorted(target-hits),"behavior_preserved":bool(behavior_preserved),
            "parent_replay_cycles":parent_cost,"child_replay_cycles":child_cost,
            "accepted":record["status"]=="accepted" and behavior_preserved and target<=hits and child_cost<parent_cost}
        if result["accepted"] and not any(e["parents"]==result["parents"] and e["child"]==result["child"] for e in self.replacements):
            ind=self.replays[record["candidate_digest"]][0]
            child=next((e for e in self.archive.entries if e.record["candidate_digest"]==record["candidate_digest"]),None)
            if child is None:
                child=member(ind,record,trace)
                runtime=getattr(getattr(self.e,"local",self.e),"runtime_workloads",{}).get(record["candidate_digest"])
                if runtime is not None:
                    child.individual=replace(ind,blocks=runtime.blocks,mode="blocks",suffix=None,bridge=False,budget=None,reference_entry_policy="drained",
                        boundary_waits=reusable_boundary_waits(runtime,trace))
                child.objectives=self.archive.score(child)
            self.archive.replace_parents(parents,child)
            self.replacements.append(result)
        return result
    def compose(self, parent, other, *, whole_donor=False, targets=None):
        """Reuse an executed suffix under a different, real request prefix."""
        from .request_features import slice_requests, dependency_groups
        left, right = evolution_block(parent.individual), evolution_block(other.individual)
        key = (parent.record["candidate_digest"], other.record["candidate_digest"])
        event={"parents":list(key),"reference_entry_policy":"drained"};evidence=None
        self.composition_events.append(event)
        def finish(reason):
            event["end_reason"]=reason
            if evidence is not None:evidence["end_reason"]=reason
        if key in self.composition_attempts:
            self.bridge_skips["composition_already_tried"] += 1
            return finish("composition_already_tried")
        self.composition_attempts.add(key)
        cached=None
        donor_contract=None
        retained_context=None
        causal_cut=None
        whole_contract=None
        parent_request_count=len(left.requests)
        donor_ind=self.replays.get(other.record["candidate_digest"],(other.individual,None))[0]
        # A composition must carry the donor's causal setup. Establish an actual
        # dependency-safe service boundary before attempting entry reconstruction.
        # Keep the setup as executable requests, not as an assigned hidden state.
        runtime=getattr(getattr(self.e,"local",self.e),"runtime_workloads",{}).get(other.record["candidate_digest"])
        donor_parts=runtime.blocks if runtime is not None else donor_ind.blocks
        if whole_donor and donor_ind.suffix is None and len(donor_parts)==1:
            max_context=int(self.e.protocol.get("bridge",{}).get("max_context_requests",64))
            donor_trace=self.e.trace_for(other.record["candidate_digest"])
            accepted={e.payload["request_id"]:e.cycle for e in donor_trace.events if e.kind=="request"} if donor_trace is not None else {}
            completed={e.payload["request_id"]:e.cycle for e in donor_trace.events if
                e.kind=="completed" or e.kind=="rtl_event" and e.payload.get("kind")=="write_interface_completed"} if donor_trace is not None else {}
            cuts=[i for i in range(getattr(self.e,"minimum_context_requests",1),len(right.requests))
                if parent_request_count+i<=max_context and
                all(j in completed for j in range(i)) and
                all(j in accepted for j in range(i,len(right.requests))) and
                max(completed[j] for j in range(i))<=min(accepted[j] for j in range(i,len(right.requests))) and
                not any(g[0]<i<=g[-1] for g in dependency_groups(right))]
            if cuts:
                service_ids=[c["request_id"] for c in request_services(donor_trace)
                    if type(c.get("request_id")) is int] if donor_trace is not None else []
                anchor=service_ids[len(service_ids)//2] if service_ids else cuts[len(cuts)//2]
                causal_cut=min(cuts,key=lambda i:(abs(i-anchor),i))
                whole_donor=False
                event["retained_causal_context_requests"]=causal_cut
        if whole_donor:
            from .relations import select_requests
            runtime=getattr(getattr(self.e,"local",self.e),"runtime_workloads",{}).get(other.record["candidate_digest"])
            parts=runtime.blocks if runtime is not None else (*other.individual.blocks,*suffix_blocks(other.individual.suffix))
            waits=reusable_boundary_waits(runtime,self.e.trace_for(other.record["candidate_digest"])) if runtime is not None else other.individual.boundary_waits
            parts=tuple(select_requests(b,range(len(b.requests)),prefix="target-") for b in parts)
            if self.platform=="opendram":
                from ..opendram_backend import request_arrival_schedule
                parts=tuple(replace(b,requests=tuple(replace(r,arrival_cycle=arrival*4) for r,arrival in zip(b.requests,
                    request_arrival_schedule(b.requests,other.individual.initial_wait if i==0 else 0)))) for i,b in enumerate(parts))
            suffix=WorkloadIR("merged-fragments",parts,metadata={"drain_block_boundaries":True,"block_boundary_waits_ck":list(waits or (0,)*(len(parts)-1))})
            reference={**other.record,"suffix_request_start":0,"suffix_request_count":len(right.requests),"suffix_boundary_cycle":0}
            rt=self.e.trace_for(other.record["candidate_digest"])
            donor_contract=behavior_contract(reference,rt)
        elif donor_ind.suffix is None:
            # Establish one actual block boundary, then reuse it for new prefixes.
            cuts = [i for i in range(getattr(self.e,"minimum_context_requests",1),len(right.requests))
                    if not any(g[0] < i <= g[-1] for g in dependency_groups(right))]
            if not cuts:
                self.bridge_skips["no_fragment_boundary"] += 1;return finish("no_fragment_boundary")
            donor_trace=self.e.trace_for(other.record["candidate_digest"])
            service_ids=[e.payload["request_id"] for e in donor_trace.events if e.kind in CAS_COMMANDS and
                type(e.payload.get("request_id")) is int] if donor_trace else []
            anchor=service_ids[len(service_ids)//2] if service_ids else cuts[len(cuts)//2]
            cut = causal_cut if causal_cut is not None else min(cuts,key=lambda i:abs(i-anchor))
            reference_prefix = slice_requests(right,0,cut)
            suffix = slice_requests(right,cut)
            from .relations import select_requests
            reference_prefix=select_requests(reference_prefix,range(len(reference_prefix.requests)),prefix="reference-")
            suffix=select_requests(suffix,range(len(suffix.requests)),prefix="target-")
            if targets is not None:
                retained_context=reference_prefix
                whole_contract=behavior_contract({**other.record,"suffix_request_start":0,
                    "suffix_request_count":len(right.requests),"suffix_boundary_cycle":0},donor_trace)
            donor_record={**other.record,"suffix_request_start":cut,"suffix_boundary_cycle":0}
            donor_contract=behavior_contract(donor_record,donor_trace)
            if donor_contract is None:
                self.bridge_skips["missing_donor_behavior"]+=1;return finish("missing_donor_behavior")
            refkey = digest({"prefix":canonical_block(reference_prefix),"suffix":canonical_block(suffix),
                "initial_wait":other.individual.initial_wait})
            if self.platform != "ramulator2" and not self.feature_limits.get("axi") and any(r.source_id or r.burst_length!=1 for r in right.requests):
                self.bridge_skips["boundary_requires_single_source_single_beat"]+=1;return finish("unsupported_boundary")
            cached = self.composition_references.get(refkey)
            if cached:
                reference,rt=cached["reference"],cached["trace"];self.bridge_reference_reuses+=1
            else:
                reference_ind=Individual((reference_prefix,),mode="blocks",initial_wait=other.individual.initial_wait,suffix=suffix,bridge=True,
                    budget=ExecutionBudget(max_context_requests=self.e.max_requests,max_context_cycles=self.cost_window,
                        max_total_requests=self.e.max_requests,max_total_cycles=self.cost_window),
                    parent_ids=(other.record["candidate_digest"],),operator="full_context_reference")
                reference,rt=self.observe(reference_ind,"bridge_reference")
                if reference["status"]!="accepted" or rt is None:return finish("reference_failed")
                self.composition_references[refkey]={"reference":reference,"trace":rt}
            if not preserves_behavior(donor_contract,reference,rt):
                # Try a refresh boundary only after an ordinary drained reference
                # failed its unchanged contract, and only on a supporting backend.
                if (donor_contract.get("refresh_relations") and self.e.invocations<self.e.limit
                        and "post_refresh" in getattr(self.e,"reference_entry_policies",())):
                    refresh_key=digest({"drained_reference":refkey,"entry_policy":"post_refresh"})
                    refresh_cached=self.composition_references.get(refresh_key)
                    if refresh_cached:
                        reference,rt=refresh_cached["reference"],refresh_cached["trace"]
                        self.bridge_reference_reuses+=1
                    else:
                        refresh_ind=Individual((reference_prefix,),mode="blocks",
                            initial_wait=other.individual.initial_wait,suffix=suffix,bridge=True,
                            budget=ExecutionBudget(max_context_requests=self.e.max_requests,max_context_cycles=self.cost_window,
                                max_total_requests=self.e.max_requests,max_total_cycles=self.cost_window),
                            parent_ids=(other.record["candidate_digest"],),operator="full_context_reference",
                            reference_entry_policy="post_refresh")
                        reference,rt=self.observe(refresh_ind,"bridge_refresh_reference")
                        if reference["status"]=="accepted" and rt is not None:
                            self.composition_references[refresh_key]={"reference":reference,"trace":rt}
                    event["reference_entry_policy"]="post_refresh"
                if reference["status"]!="accepted" or rt is None or not preserves_behavior(donor_contract,reference,rt):
                    self.bridge_skips["drained_reference_changes_donor_behavior"]+=1
                    event.update(reference=reference["candidate_digest"],donor_behavior_contract=donor_contract,reference_preserves_donor=False)
                    return finish("reference_changes_donor_behavior")
            if retained_context is not None:
                full_reference={**reference,"suffix_request_start":0,"suffix_request_count":len(right.requests),
                    "suffix_boundary_cycle":0}
                reference_hits={h["point_id"] for h in reference.get("point_hits",()) if h["hit"]}
                event["reference_preserves_full_donor_behavior"]=preserves_behavior(whole_contract,full_reference,rt)
                event["reference_missing_donor_ids"]=sorted(other.hits-reference_hits)
                if not event["reference_preserves_full_donor_behavior"] or event["reference_missing_donor_ids"]:
                    return finish("reference_changes_full_donor")
        else:
            reference=other.record
            rt=self.e.trace_for(other.record["candidate_digest"])
            suffix=donor_ind.suffix
            event["reference_entry_policy"]=donor_ind.reference_entry_policy
        suffix_flat=suffix_program(suffix)
        if self.e.invocations>=self.e.limit:return finish("launch_budget_exhausted")
        config=self.e.protocol.get("bridge",{})
        max_context=int(config.get("max_context_requests",64))
        max_probes=int(config.get("max_probes_per_action",2))
        if max_probes<1:return finish("probe_budget_exhausted")
        if len(left.requests)>min(max_context,self.e.max_requests-len(suffix_flat.requests)):
            available=min(max_context,self.e.max_requests-len(suffix_flat.requests))
            cuts=[i for i in range(getattr(self.e,"minimum_context_requests",1),available+1)
                  if not any(g[0]<i<=g[-1] for g in dependency_groups(left))]
            if not cuts:return finish("context_request_budget")
            left=slice_requests(left,0,max(cuts))
        if self.platform != "ramulator2" and not self.feature_limits.get("axi") and any(r.source_id or r.burst_length!=1 for r in (*left.requests,*suffix_flat.requests)):
            self.bridge_skips["boundary_requires_single_source_single_beat"]+=1;return finish("unsupported_boundary")
        contract=donor_contract or behavior_contract(reference,rt)
        if contract is None:
            self.bridge_skips["missing_reference_behavior"]+=1;return finish("missing_reference_behavior")
        from .relations import select_requests
        left=select_requests(left,range(len(left.requests)),prefix="context-")
        left_blocks=(left,);left_waits=()
        if len(left.requests)==len(requests(parent.individual)) and parent.individual.suffix is None:
            left_blocks=tuple(select_requests(b,range(len(b.requests)),prefix="context-") for b in parent.individual.blocks)
            left_waits=parent.individual.boundary_waits
        if retained_context is not None:
            # The reference prefix was verified with the suffix above. Retain it
            # after the new parent's drained context, and prepare only its live-out.
            left_blocks=(*left_blocks,retained_context)
            left_waits=(*(left_waits or (0,)*(len(left_blocks)-2)),other.individual.initial_wait)
            left=replace(left,requests=(*left.requests,*retained_context.requests))
            if len(left.requests)>max_context:return finish("causal_context_request_budget")
        parent_reference={**parent.record,"suffix_request_start":0,"suffix_request_count":len(requests(parent.individual)),"suffix_boundary_cycle":0}
        parent_contract=behavior_contract(parent_reference,self.e.trace_for(parent.record["candidate_digest"]))
        def replacement(record,trace):
            prefix_record={**record,"suffix_request_start":0,"suffix_request_count":parent_request_count,"suffix_boundary_cycle":0}
            donor_preserved=True
            if whole_contract is not None:
                # Include the retained setup in the original donor obligation.
                # Its services occur before the suffix boundary but retain IDs.
                entry=next((b["before"]["cycle"] for b in trace.metadata.get("block_boundaries",())
                    if b["block_id"]==retained_context.block_id),None) if trace is not None else None
                donor_record={**record,"suffix_request_start":parent_request_count,
                    "suffix_request_count":len(right.requests),"suffix_boundary_cycle":entry}
                donor_preserved=entry is not None and preserves_behavior(whole_contract,donor_record,trace)
            result=self.accept_replacement(targets or (parent,other),record,trace,
                donor_preserved and preserves_behavior(contract,record,trace) and preserves_behavior(parent_contract,prefix_record,trace))
            event["replacement"]=result
            return result
        pre,projection=suffix_projection(rt,suffix_flat,reference.get("suffix_boundary_cycle"))
        # Restore only banks supporting the fixed contract; precise entry timers
        # are free unless a fragment explicitly requires latency retention.
        needed={str(x[1]) for x in contract["services"]}
        fields={k:v for k,v in pre.fields.items() if k!="timing_remaining_max"}
        fields["bank_rows"]={k:v for k,v in fields.get("bank_rows",{}).items() if k in needed}
        fields["bank_serviced"]={k:v for k,v in fields.get("bank_serviced",{}).items() if k in needed}
        pre=Precondition(fields=fields)
        budget=ExecutionBudget(max_context_requests=max_context,max_context_cycles=self.cost_window,
            max_total_requests=self.e.max_requests,max_total_cycles=self.cost_window,
            max_bridge_requests=int(config.get("max_bridge_requests",16)),
            max_bridge_cycles=min(int(config.get("max_bridge_cycles",20000)),self.e.horizon))
        direct_ind=Individual(left_blocks,mode="blocks",initial_wait=parent.individual.initial_wait,suffix=conditioned_suffix(suffix,Precondition()),bridge=True,
            budget=budget,parent_ids=key,operator="fragment_composition",boundary_waits=left_waits,
            reference_entry_policy=event["reference_entry_policy"] if retained_context is not None else "drained")
        reason=self.composition_budget_reason((*left_blocks,*suffix_blocks(suffix)))
        if reason:
            self.bridge_skips[reason]+=1
            return finish(reason)
        direct,dt=self.observe(direct_ind,"context_probe")
        tolerance=self.e.protocol["bridge"]["latency_tolerance_ck"]
        full_sig=suffix_signature(reference,rt)
        direct_sig=suffix_signature(direct,dt) if dt is not None and direct["status"]=="accepted" else None
        evidence={"reference":reference["candidate_digest"],"reference_reused":bool(donor_ind.suffix is not None or cached),
            "reference_preserves_donor":True,"donor_behavior_contract":contract,
            "direct":direct["candidate_digest"],"bridged":None,"state_projection":projection,
            "target_precondition":pre.as_dict(),"full_signature":full_sig,"direct_signature":direct_sig,
            "bridge_signature":None,"direct_retains_full":retained(full_sig,direct_sig,tolerance),
            "behavior_contract":contract,"direct_preserves_behavior":preserves_behavior(contract,direct,dt),
            "bridge_preserves_behavior":False,
            "bridge_retains_full":False,"bridge_status":"not_attempted","bridge_operations":[],
            "bridge_executed_operation_count":0,"bridge_request_count":0,"bridge_cycles":0,
            "state_after_verified":False,"bridge_launch_charged":False,
            "context_requests":{"full":len(right.requests)-len(suffix_flat.requests),"short":len(left.requests)},
            "launches_charged":int(direct.get("new_true_evaluations",0)),"purpose":"fragment_composition"}
        self.contractions.append(evidence)
        event.update(reference=reference["candidate_digest"],direct=direct["candidate_digest"],
            bridged=None,state_projection=projection,direct_status=direct["status"])
        evidence["effective_budget"]={**budget.as_dict(),"max_probes_per_action":max_probes,
            "probe_rule":"direct and prepared trials; reference executions separately charged to shared launch cap"}
        if direct["status"]!="accepted" or dt is None:return finish("direct_failed")
        if evidence["direct_preserves_behavior"]:
            event["direct_preserves_behavior"]=True
            replacement(direct,dt)
            return finish("direct_preserved")
        if self.e.invocations>=self.e.limit:return finish("launch_budget_exhausted")
        if self.variant=="no_entry_preparation":return finish("entry_preparation_disabled")
        if int(direct.get("new_true_evaluations",0))>=max_probes:return finish("probe_budget_exhausted")
        from .execution import planning_state, bridge_execution_budget
        from .semantics import check_condition
        state=planning_state(dt,direct["suffix_boundary_cycle"])
        planning_budget=bridge_execution_budget(dt,direct["suffix_boundary_cycle"],budget,self.e.horizon)
        preliminary=plan(state,pre,self.capability,planning_budget,context_requests=len(left.requests),suffix_requests=len(suffix_flat.requests),
            protected_addresses=protected_request_addresses(suffix_flat,self.platform,beat_bytes=getattr(self,"feature_limits",{}).get("beat_bytes")))
        if (contract.get("refresh_relations") or contract.get("row_history_windows") or contract.get("refresh_exclusions")) and not refresh_relations_preserved(contract,direct,dt):
            window=refresh_entry_window(contract,direct,dt,preliminary,4 if self.platform!="ramulator2" else 1)
            if window is None:return finish("refresh_window_unavailable")
            pre=Precondition(fields={**pre.fields,"entry_cycle_window":window})
            evidence["target_precondition"]=pre.as_dict()
            evidence["refresh_entry_window"]=window
        if check_condition(state,pre,self.capability)["status"]=="legal":
            event["state_already_satisfied"]=True;evidence["state_already_satisfied"]=True
            return finish("entry_satisfied_behavior_different")
        planned=plan(state,pre,self.capability,planning_budget,context_requests=len(left.requests),suffix_requests=len(suffix_flat.requests),
            protected_addresses=protected_request_addresses(suffix_flat,self.platform,beat_bytes=getattr(self,"feature_limits",{}).get("beat_bytes")))
        if not planned.legal or not planned.operations:
            event["bridge_status"]=planned.status;evidence["bridge_status"]=planned.status
            return finish("planning_"+planned.status)
        if hasattr(self.e,"set_planning_source"):self.e.set_planning_source(direct["candidate_digest"])
        bridged,bt=self.observe(replace(direct_ind,suffix=conditioned_suffix(suffix,pre),operator="bridge"),"bridge_candidate")
        bp=bridged.get("bridge_plan") or {}
        signature=suffix_signature(bridged,bt) if bt is not None and bridged["status"]=="accepted" else None
        evidence.update(bridged=bridged["candidate_digest"],bridge_signature=signature,
            bridge_preserves_behavior=preserves_behavior(contract,bridged,bt),
            bridge_retains_full=retained(full_sig,signature,tolerance),bridge_status=bp.get("status"),
            bridge_operations=bp.get("operations",[]),bridge_executed_operation_count=len(bp.get("operations",[])),
            bridge_request_count=bp.get("observed_bridge_requests",bp.get("bridge_request_count",0)),
            bridge_cycles=bp.get("bridge_cycles",0),state_after_verified=bp.get("state_after_verified",False),
            bridge_launch_charged=bool(bridged.get("new_true_evaluations")))
        evidence["completion_cycles_saved"]=(reference.get("completion_cycles") or 0)-(bridged.get("completion_cycles") or 0)
        evidence["preparation_requests_saved"]=evidence["context_requests"]["full"]-len(left.requests)-evidence["bridge_request_count"]
        evidence["launches_charged"]+=int(bridged.get("new_true_evaluations",0))
        evidence["refresh_relations_preserved"]=refresh_relations_preserved(contract,bridged,bt)
        event.update(bridged=bridged["candidate_digest"],bridge_status=bridged["status"],
            new_public_ids=bridged.get("discovery_new_public_ids",[]))
        replacement(bridged,bt)
        finish("prepared_preserved" if evidence["bridge_preserves_behavior"] and evidence["state_after_verified"] else "prepared_behavior_different" if bridged["status"]=="accepted" else "prepared_failed")

    def program_context(self):
        if not hasattr(self, "design_context"):
            if hasattr(self.e, "program_context"):
                self.design_context=self.e.program_context(self.feature_limits)
                return self.design_context
            from .llm_peers import LLMPeerPolicy
            from .llm_proposals import program_platform_knowledge
            reader=LLMPeerPolicy("VerilogReaderStyleDDR",None,None,platform=self.platform)
            sources={name:"\n".join(f"{i}: {line}" for i,line in enumerate(text.splitlines(),1)) for name,text in reader.source(self.feature_limits).items()}
            self.design_context={"platform":self.platform,"geometry":self.feature_limits,
                "platform_knowledge":program_platform_knowledge(self.platform,self.e.config,self.timing),
                "execution_limits":{"max_requests":self.e.max_requests,"observation_cycles":self.e.horizon,
                    "max_total_gap_ck":min(85000,int(.85*self.e.horizon))},
                "sources":sources,"source_hashes":reader.source_manifest,
                "interface":{"axi":bool(self.feature_limits.get("axi")),
                    "sources":self.feature_limits.get("sources",1),
                    "burst_lengths":self.feature_limits.get("burst_lengths",[1]),
                    "beat_bytes":self.feature_limits.get("beat_bytes",0),
                    "completion":"AXI B/R responses" if self.feature_limits.get("axi") else
                        "native interface completion; data checking follows backend observability"}}
        return self.design_context

    def program_revision_chain(self, key):
        chain=[]
        for event in reversed(self.events):
            if event.get("candidate_digest")==key and "revision_comparison" in event:
                chain.append({"status":event.get("status"),"comparison":event["revision_comparison"]})
                parents=event.get("parent_ids",())
                if not parents or len(chain)>=4:break
                key=parents[0]
        return list(reversed(chain))

    def program_examples(self):
        """Bound prompt size using actual archive inputs and observed outcomes."""
        from .llm_proposals import request_program_input
        examples=[]
        for entry in self.archive.entries:
            key=entry.record["candidate_digest"]
            runtime=getattr(getattr(self.e,"local",self.e),"runtime_workloads",{}).get(key)
            pb=evolution_block(entry.individual,runtime,preserve_boundaries=True)
            feedback=execution_feedback(self.e.trace_for(key),pb,entry.record)
            if not feedback["activity"]["observation_available"]:continue
            examples.append({"candidate_digest":key,
                "program":request_program_input(pb,runtime.metadata.get("initial_delay_cycles",entry.individual.initial_wait) if runtime is not None else entry.individual.initial_wait),
                "evidence":{k:feedback[k] for k in ("summary","activity","refresh_windows","command_history")}})
        # Select examples by observed behavior, rather than always showing the
        # earliest and latest traffic (which can be nearly identical programs).
        def features(example):
            evidence=example["evidence"]
            return {"requests":len(example["program"]["requests"]),
                **{k:v for k,v in evidence["summary"].items() if type(v) in (int,float)}}
        if len(examples)<2:return examples
        vectors=[features(example) for example in examples]
        keys=set().union(*(v.keys() for v in vectors))
        scales={k:max(1.,max(v.get(k,0) for v in vectors)-min(v.get(k,0) for v in vectors)) for k in keys}
        first=max(range(len(examples)),key=lambda i:(len(examples[i]["program"]["requests"]),examples[i]["candidate_digest"]))
        second=max((i for i in range(len(examples)) if i!=first),
            key=lambda i:(sum(abs(vectors[i].get(k,0)-vectors[first].get(k,0))/scales[k] for k in keys),
                examples[i]["candidate_digest"]))
        return [examples[first],examples[second]]

    def interaction_fragment(self, parent, other):
        """Carry an observed complementary interaction into the actual cross."""
        from .relations import observed_fragment
        key=parent.record["candidate_digest"]
        trace=self.e.trace_for(key)
        witnesses={}
        transition_tokens(trace,witnesses=witnesses)
        complementary=sorted((parent.tokens-other.tokens)&witnesses.keys())
        candidates=complementary or sorted(witnesses)
        token=self.rng.choice(candidates) if candidates else None
        block=evolution_block(parent.individual)
        ids=witnesses[token] if token is not None else ()
        fragment=observed_fragment(block,trace,self.rng.randrange(1<<30),anchor_ids=ids)
        window=fragment.metadata.get("fragment_window_ck")
        if window:window=list(map(request_plan_clock(trace),window))
        return fragment,{"parent":key,"target_transition":token,
            "complementary":token in complementary,
            "anchor_labels":fragment.metadata.get("fragment_anchor_labels",[]),
            "window_ck":window,
            "fragment_requests":len(fragment.requests)}

    def exploration_enabled(self):
        return bool(self.e.protocol.get("request_program",{}).get("exploration_agent",False))

    def exploration_support(self, goals):
        """Count accepted executions containing each proposed command relation."""
        support={exploration_goal_identity(g):0 for g in goals}
        cache=getattr(self,"exploration_support_cache",{})
        for key,(individual,record) in self.replays.items():
            if record.get("status")!="accepted":continue
            trace=None
            for goal in goals:
                identity=exploration_goal_identity(goal)
                if goal.get("metric")!="event_sequence_occurrences":
                    if goal.get("request_groups"):
                        # Label-scoped concurrency is measured on its own
                        # executions, never substituted with a global count.
                        if trace is None:trace=self.e.trace_for(key)
                        value=self.exploration_measure(goal,key,trace=trace)
                        support[identity]+=isinstance(value,(int,float)) and (
                            value>=goal["target"] if goal["direction"]=="increase" else value<=goal["target"])
                        continue
                    pair=(goal["metric"],key)
                    if pair not in cache:
                        if trace is None:trace=self.e.trace_for(key)
                        runtime=getattr(getattr(self.e,"local",self.e),"runtime_workloads",{}).get(key)
                        block=evolution_block(individual,runtime,preserve_boundaries=True)
                        summary=execution_feedback(trace,block,record)["summary"]
                        cache.update({(metric,key):value for metric,value in summary.items()})
                        cache.setdefault(pair,None)
                    value=cache[pair]
                    support[identity]+=isinstance(value,(int,float)) and (
                        value>=goal["target"] if goal["direction"]=="increase" else value<=goal["target"])
                    continue
                # Labels bind a measurement to one program. Compare the same
                # command/resource relation across programs without local labels.
                relation={k:v for k,v in goal.items() if k!="request_groups"}
                relation["event_sequence"]={**goal["event_sequence"],"request_labels":[]}
                pair=(exploration_goal_identity(relation),key)
                if pair not in cache:
                    if trace is None:trace=self.e.trace_for(key)
                    cache[pair]=self.exploration_measure(relation,key,trace=trace)
                support[identity]+=bool(cache[pair])
        self.exploration_support_cache=cache
        return support

    def exploration_goal(self, goal, memory):
        """Keep a continued question's measurement contract stable."""
        goal=dict(goal)
        # Each question has one executable measurement. Inherited transition
        # tokens and model-selected event sequences are separate representations.
        if goal.get("metric")!="event_sequence_occurrences":goal.pop("event_sequence",None)
        if goal.get("metric")!="interaction_observed":goal.pop("target_transition",None)
        continuation=goal.get("continue_goal_id")
        if continuation:
            saved=next((g for g in reversed(memory) if g.get("goal_id")==continuation),None)
            if saved is None:raise ValueError("unknown exploration goal id")
            fields=("metric","direction","target","request_groups")+( ("event_sequence",) if saved.get("metric")=="event_sequence_occurrences" else
                ("target_transition",) if saved.get("metric")=="interaction_observed" else ())
            for field in fields:
                equivalent=(exploration_goal_identity({**saved,"event_sequence":goal[field]})==exploration_goal_identity(saved)
                    if field=="event_sequence" and field in goal else goal.get(field)==saved.get(field))
                if field in goal and not equivalent:
                    raise ValueError("continued exploration goal changes its measurement contract; omit continue_goal_id for a new question")
                if field in saved:goal[field]=saved[field]
            goal={**goal,**{k:saved[k] for k in ("goal_id","question","metric","direction","target","goal_origin") if k in saved}}
            goal.pop("event_sequence",None)
            if saved.get("metric")=="event_sequence_occurrences":goal["event_sequence"]=saved["event_sequence"]
        else:
            goal={**goal,"goal_id":exploration_goal_identity(goal)}
            if goal["metric"]=="event_sequence_occurrences":
                previous=next((g for g in reversed(memory)
                    if exploration_goal_identity(g)==goal["goal_id"]),None)
                if previous and goal.get("target")!=previous.get("target"):
                    raise ValueError("changing only the event occurrence target does not create a new exploration goal; continue the saved measurement or change the event relationship")
        if goal["metric"]=="interaction_observed":
            if not goal.get("target_transition") or goal["direction"]!="increase" or goal["target"]!=1:
                raise ValueError("interaction_observed requires target_transition, direction increase and target 1")
        if goal["metric"]=="event_sequence_occurrences":
            spec=goal.get("event_sequence")
            if not spec:raise ValueError("event sequence goal needs an executable event_sequence")
            if "resource_relations" in spec and len(spec["resource_relations"])!=max(0,sum(k!="REF" for k in spec["kinds"])-1):
                raise ValueError("resource_relations must describe each adjacent non-REF command pair")
        capacity=getattr(getattr(self,"e",None),"config",{}).get("outstanding_per_source")
        if isinstance(capacity,int):capacity=[capacity]*getattr(self,"feature_limits",{}).get("sources",1)
        if (capacity and goal["metric"] in {"peak_pending_requests","max_pending_at_refresh"}
                and goal.get("direction")=="increase" and goal["target"]>sum(capacity)):
            raise ValueError(f"exploration target exceeds configured total driver outstanding capacity {sum(capacity)}; choose an achievable controller observation")
        return goal

    @staticmethod
    def cross_anchors(transfer, parent_input):
        """Map observed donor requests to the current child, including nested crosses."""
        labels={r["label"] for r in parent_input["requests"]}
        return [[f"p{side}-{label}" for label in goal.get("anchor_labels",())
                 if f"p{side}-{label}" in labels]
                for side,goal in enumerate(transfer["goals"])]

    @staticmethod
    def validate_cross_goal(goal, available_groups):
        """Bind a joint exploration question to retained material from each donor."""
        groups=goal.get("request_groups",[])
        if len(groups)!=2 or any(not g or len(set(g))!=len(g) for g in groups):
            raise ValueError("cross-parent goal needs two nonempty request_groups, one per parent")
        if any(not set(g)<=set(available) for g,available in zip(groups,available_groups)):
            raise ValueError("cross-parent request_groups must select retained labels from their respective parents")
        if goal["metric"] not in {"event_sequence_occurrences","peak_pending_requests","max_pending_at_refresh"}:
            raise ValueError("cross-parent goal needs a joint service sequence or scoped pending-request observation")
        if goal["metric"]!="event_sequence_occurrences" and goal["direction"]=="increase" and goal["target"]>sum(map(len,groups)):
            raise ValueError("joint pending target exceeds the number of selected participating requests")
        if goal["metric"]=="event_sequence_occurrences":
            spec=goal["event_sequence"]
            if sum(k in {"RD","WR"} for k in spec["kinds"])<2 or spec.get("request_relation")=="same_request":
                raise ValueError("cross-parent sequence needs services from two distinct parent requests")
            labels=set(spec.get("request_labels",[]));participants=set().union(*map(set,groups))
            if labels and labels!=participants:
                raise ValueError("cross-parent event request_labels must be empty or equal the selected request_groups")

    def exploration_query(self, query):
        """Page actual events from executed inputs; expose no evaluator predicates."""
        from .llm_proposals import request_program_input
        key=query["candidate_digest"]
        if key not in self.replays:return {"error":"candidate is not an executed search input"}
        ind,record=self.replays[key]
        runtime=getattr(getattr(self.e,"local",self.e),"runtime_workloads",{}).get(key)
        pb=evolution_block(ind,runtime,preserve_boundaries=True)
        labels={i:r.label for i,r in enumerate(pb.requests)}
        wanted=set(query.get("request_labels",[]));kinds=set(query.get("kinds",[]))
        unknown=wanted-set(labels.values())
        if unknown:return {"error":"unknown request labels","labels":sorted(unknown)}
        trace=self.e.trace_for(key)
        if trace is None:return {"error":"trace unavailable"}
        plan_ck=request_plan_clock(trace)
        offset=int(query.get("offset",0));events=[];count=0
        if offset<0:return {"error":"offset must be nonnegative"}
        for e in trace.events:
            label=labels.get(e.payload.get("request_id"))
            if kinds and e.kind not in kinds:continue
            if wanted and label not in wanted:continue
            cycle=plan_ck(e.cycle)
            if cycle<query.get("start_ck",0) or cycle>query.get("end_ck",float("inf")):continue
            if offset<=count<offset+128:
                events.append({"cycle":cycle,"kind":e.kind,"request_label":label,"payload":e.payload})
            count+=1
        return {"candidate_digest":key,"query":query,"matching_events":count,"events":events,
            "next_offset":offset+len(events) if offset+len(events)<count else None,
            "program":request_program_input(pb,runtime.metadata.get("initial_delay_cycles",ind.initial_wait)
                if runtime is not None else ind.initial_wait)}

    def exploration_outcome(self, goal, key, feedback, *, parent_key=None, new_coverage=0):
        """Update a compact question history with measured outcomes, including failures."""
        metric=goal["metric"];value=feedback.get("summary",{}).get(metric)
        if metric in {"event_sequence_occurrences","interaction_observed"} or goal.get("request_groups"):
            value=self.exploration_measure(goal,key)
        previous=getattr(self,"exploration_goals",{}).get(parent_key)
        same=(previous is not None
            and exploration_goal_identity(previous)==exploration_goal_identity(goal)
            and previous.get("goal_origin")==goal.get("goal_origin"))
        history=next((g for g in reversed(getattr(self,"exploration_memory",[]))
            if exploration_goal_identity(g)==exploration_goal_identity(goal)),None)
        baseline=previous.get("last_observed") if same else goal.get("baseline")
        target=goal["target"]
        status=feedback.get("status")
        measured_trace=metric in {"event_sequence_occurrences","interaction_observed"} and key in getattr(self,"replays",{})
        direction=goal.get("direction","increase")
        # A partial trace proves an occurrence lower bound, never a final upper bound.
        observed=status=="accepted" or measured_trace and status=="budget_exceeded" and direction=="increase"
        reached=observed and isinstance(value,(int,float)) and (value>=target if direction=="increase" else value<=target)
        progress=observed and isinstance(value,(int,float)) and isinstance(baseline,(int,float)) and (value>baseline if direction=="increase" else value<baseline)
        state={**goal,"last_observed":value,"candidate_digest":key,
            "attempts":history.get("attempts",0)+1 if history else 1,
            "stagnant_attempts":0 if progress else (history.get("stagnant_attempts",0)+1 if history else 1),
            "outcome":"reached" if reached else "progress" if progress else "no_progress",
            "execution_status":feedback.get("status"),
            "new_coverage":new_coverage,
            "checked_read_events":feedback.get("summary",{}).get("checked_read_events"),
            "observed_summary":feedback.get("summary",{}),
            "prediction":goal.get("prediction")}
        if not hasattr(self,"exploration_memory"):self.exploration_memory=[];self.exploration_goals={}
        self.exploration_memory.append(state)
        if status=="accepted" or status in {"budget_exceeded","correctness_failure","observation_incomplete"} and key in getattr(self,"replays",{}):
            self.exploration_goals[key]=state
        elif same and key==parent_key:
            # A rejected/no-op revision still consumes this parent's attempt.
            # Keep its last execution measurement, but advance stagnation so
            # archive selection cannot resurrect the previous progress state.
            self.exploration_goals[key]={**state,"last_observed":previous.get("last_observed"),
                "execution_status":previous.get("execution_status"),
                "observed_summary":previous.get("observed_summary",{})}
        return state

    def exploration_measure(self, goal, key, *, diagnostic=False, trace=None):
        """Interpret a model-selected event relation against actual commands."""
        if key not in self.replays:return None
        if goal.get("metric")=="interaction_observed":
            trace=self.e.trace_for(key)
            if trace is None:return None
            occurrences={} if diagnostic else None
            observed=transition_tokens(trace,occurrences=occurrences);token=goal["target_transition"]
            value=int(token in observed)
            if diagnostic:
                plan_ck=request_plan_clock(trace)
                for item in occurrences.get(token,[])[:4]:
                    item["window_ck"]=list(map(plan_ck,item["window_ck"]))
            return {"target_transition":token,"value":value,
                "matching_occurrences":occurrences.get(token,[])[:4],
                "observed_transitions":sorted(observed),
                "encoding":{"queue":"queue:(read_bucket,write_bucket,write_mode)>(read_bucket,write_bucket,write_mode). Each bucket is min(4, floor(actual_length/2)): 0=0..1, 1=2..3, 2=4..5, 3=6..7, 4=8 or more. None means write_mode was not observed. Tuple positions are read then write; they are not exact queue lengths.",
                    "service":"service:previous_direction>current_direction:resource_relation:openN:pendingN. openN=min(4,number_of_open_banks); pendingN=min(4,floor(interface_pending_requests/4)). same_row is same bank and row; conflict is same bank with different row; same_bg and diff_bg compare different banks."},
                "interpretation":"Presence of the exact parent interaction in this executed child."} if diagnostic else value
        spec=goal.get("event_sequence")
        if not spec and not goal.get("request_groups"):return None
        ind,_=self.replays[key]
        runtime=getattr(getattr(self.e,"local",self.e),"runtime_workloads",{}).get(key)
        pb=evolution_block(ind,runtime,preserve_boundaries=True)
        labels={i:r.label for i,r in enumerate(pb.requests)}
        groups=[{i for i,label in labels.items() if label in group} for group in goal.get("request_groups",[])]
        if any(len(ids)!=len(group) for ids,group in zip(groups,goal.get("request_groups",[]))):return None
        if trace is None:trace=self.e.trace_for(key)
        if trace is None:return None
        if groups and goal["metric"] in {"peak_pending_requests","max_pending_at_refresh"}:
            pending=set();count=0
            participants=set().union(*groups)
            for _,batch in groupby(sorted(trace.events,key=lambda e:e.cycle),key=lambda e:e.cycle):
                batch=list(batch)
                for e in batch:
                    rid=e.payload.get("request_id")
                    if e.kind=="request":pending.add(rid)
                    elif e.kind=="completed" or e.kind=="rtl_event" and e.payload.get("kind")=="write_interface_completed":
                        pending.discard(rid)
                    elif e.payload.get("kind")=="reset_recovered":pending.clear()
                if all(pending & group for group in groups) and (goal["metric"]=="peak_pending_requests" or any(e.kind=="REF" for e in batch)):
                    count=max(count,len(pending & participants))
            return {"value":count,"request_groups":goal["request_groups"]} if diagnostic else count
        if not spec:return None
        plan_ck=request_plan_clock(trace) if diagnostic else int
        wanted=set(spec.get("request_labels",()))
        if groups:wanted=set().union(*map(set,goal["request_groups"]))
        if wanted-set(labels.values()):return None
        def request_ids(payload):
            refs=payload.get("request_beats",[])
            return {x["request_id"] for x in refs if x.get("request_id") is not None} or (
                {payload["request_id"]} if payload.get("request_id") is not None else set())
        kinds=spec["kinds"];events=[]
        for e in trace.events:
            if e.payload.get("kind")=="reset_recovered":
                events.append(("reset_boundary",{}));continue
            kind={"RDA":"RD","WRA":"WR"}.get(e.kind,e.kind)
            if kind not in kinds:continue
            if groups:
                if kind in {"RD","WR"} and not any(labels.get(i) in wanted for i in request_ids(e.payload)):continue
            elif wanted and kind!="REF" and labels.get(e.payload.get("request_id")) not in wanted:continue
            events.append((kind,{**e.payload,"cycle":plan_ck(e.cycle)}))
        relation=spec.get("resource_relation","any");bpg=trace.metadata.get("geometry",{}).get("banks_per_group",4)
        request_relation=spec.get("request_relation","any")
        if request_relation not in {"any","same_request","different_request"}:
            raise ValueError("unknown event sequence request relation")
        pair_relations=spec.get("resource_relations")
        if pair_relations is not None:
            if len(pair_relations)!=sum(k!="REF" for k in kinds)-1 or any(
                    r not in {"any","same_bank","different_bank","same_row","same_bg","different_bg"} for r in pair_relations):
                raise ValueError("resource_relations must describe each adjacent non-REF command pair")
        def matches(a,b,relation):
            pa,pb=a[1],b[1]
            if relation=="any":return True
            if "bank" not in pa or "bank" not in pb:return False
            ba=(pa.get("rank",0),pa["bank"]);bb=(pb.get("rank",0),pb["bank"])
            if relation=="same_bank":return ba==bb
            if relation=="different_bank":return ba!=bb
            if relation=="same_row":return ba==bb and pa.get("row") is not None and pa.get("row")==pb.get("row")
            ga=(ba[0],ba[1]//bpg);gb=(bb[0],bb[1]//bpg)
            return ga==gb if relation=="same_bg" else ga!=gb
        count=0;matching=[];nonmatching=[]
        for start in range(len(events)-len(kinds)+1):
            window=events[start:start+len(kinds)]
            if [x[0] for x in window]!=kinds:continue
            local=[x for x in window if x[0]!="REF"]
            match=all(matches(a,b,r) for a,b,r in zip(local,local[1:],
                pair_relations if pair_relations is not None else [relation]*(len(local)-1)))
            if groups:
                services=[request_ids(p) for kind,p in window if kind in {"RD","WR"}]
                match=match and any(a & groups[0] and b & groups[1] for i,a in enumerate(services)
                    for j,b in enumerate(services) if i!=j)
            if request_relation!="any":
                services=[request_ids(p) for kind,p in window if kind in {"RD","WR"}]
                match=match and len(services)>=2 and all(services) and all(
                    bool(a&b) if request_relation=="same_request" else not a&b
                    for a,b in zip(services,services[1:]))
            if match:count+=1
            samples=matching if match else nonmatching
            if len(samples)<4:
                samples.append([{"kind":kind,"cycle":p.get("cycle"),
                    "request_label":labels.get(p.get("request_id")),
                    **{k:p[k] for k in ("rank","bank","row","col") if k in p}} for kind,p in window])
        return {"definition":spec,"value":count,"matching_windows":matching,
            "same_kinds_resource_mismatches":nonmatching,
            "interpretation":"This exact filtered command sequence and resource relation is measured here; general command_history resource transition counts describe a different observation."} if diagnostic else count

    def exploration_evidence(self, goal, key, feedback):
        """Bind the selected measurement to this exact executed parent."""
        measurement=(self.exploration_measure(goal,key,diagnostic=True)
            if goal["metric"] in {"event_sequence_occurrences","interaction_observed"} or goal.get("request_groups") else
            {"value":feedback.get("summary",{}).get(goal["metric"])})
        return {"candidate_digest":key,"goal_id":goal.get("goal_id"),
            "question":goal["question"],"metric":goal["metric"],"target":goal["target"],
            "measurement":measurement,"execution_status":feedback.get("status")}

    def llm_proposal(self, *, evolutionary=False):
        from .llm_proposals import (compile_request_program, request_program_input, request_program_execution_key,
            request_program_workload, recent_program_error_feedback)
        spec=self.e.protocol.get("request_program",{})
        if self.llm_budget_reason():return
        parent=None
        transfer=None
        if evolutionary:
            choices=[e for e in self.archive.entries if self.revision_counts[e.record["candidate_digest"]]<spec.get("max_revisions_per_program",2) and self.revision_depth.get(e.record["candidate_digest"],0)<spec.get("max_revisions_per_program",2)]
            # A crossover child is material for a new cross-parent question,
            # including children that already retained both parent transitions.
            # Give each executed child one planning opportunity even if archive
            # admission did not retain it.
            pending=[];revised_children=set()
            for prior in reversed(self.events):
                if prior.get("operator")=="llm_evolution":
                    revised_children.update(prior.get("parent_ids",[]))
                    continue
                transfer=prior.get("interaction_transfer")
                key=prior.get("candidate_digest")
                if not transfer or transfer["status"]!="accepted" or key not in self.replays:continue
                already_revised=key in revised_children
                if already_revised or self.revision_counts[key] or self.revision_depth.get(key,0)>=spec.get("max_revisions_per_program",2):continue
                ind,record=self.replays[key]
                pending.append(member(ind,record,self.e.trace_for(key)))
            if pending:
                choices=pending
            if self.exploration_enabled():
                # Continue a measured, still-progressing question even when the
                # intermediate input missed archive admission. Two stagnant
                # attempts return control to ordinary archive/goal selection.
                latest={}
                for g in getattr(self,"exploration_memory",[]):
                    latest[exploration_goal_identity(g)]=g
                active=[g for g in latest.values()
                    if (exploration_goal_can_continue(g) or g.get("execution_status")=="budget_exceeded"
                        and not self.revision_counts[g["candidate_digest"]])
                    and g["candidate_digest"] in self.replays
                    and self.revision_counts[g["candidate_digest"]]<spec.get("max_revisions_per_program",2)
                    and self.revision_depth.get(g["candidate_digest"],0)<spec.get("max_revisions_per_program",2)]
                # A measured over-budget input gets one first revision before
                # pending crossover targets. Existing revision limits still apply;
                # subsequent attempts use ordinary active-goal selection.
                repairs=[g for g in active if g.get("execution_status")=="budget_exceeded"
                    and not self.revision_counts[g["candidate_digest"]]
                    and self.revision_depth.get(g["candidate_digest"],0)<spec.get("max_revisions_per_program",2)]
                if repairs or active and not pending:
                    pool=repairs or active
                    pool=sorted(pool,key=lambda g:(g.get("stagnant_attempts",0),
                        0 if g.get("outcome")=="progress" else 1, g.get("attempts",0)))
                    g=pool[0];ind,record=self.replays[g["candidate_digest"]]
                    choices=[member(ind,record,self.e.trace_for(g["candidate_digest"]))]
            if not choices:return
            parent=self.archive.parent(self.rng,eligible=choices)
        event={"operator":"llm_evolution" if evolutionary else "llm_proposal","feedback_basis":"design_and_execution"}
        goal_validated=False
        try:
            context={**self.program_context(),"recent_program_errors":recent_program_error_feedback(self.program_errors),
                "executed_examples":self.program_examples(),
                "recent_combinations":[e["interaction_transfer"] for e in self.events if e.get("interaction_transfer")][-6:],
                "recent_integrations":[{k:e.get(k) for k in ("reference","direct","bridged","direct_preserves_behavior",
                    "bridge_preserves_behavior","refresh_relations_preserved","end_reason","context_requests",
                    "completion_cycles_saved","preparation_requests_saved")} for e in self.contractions[-6:]],
                "recent_program_outcomes":[{"operator":e["operator"],"status":e.get("status"),
                    "summary":e["result_feedback"]["summary"],
                    "revision_comparison":{k:(e.get("revision_comparison") or {}).get(k)
                        for k in ("execution_input_changed","interaction_changes","data_check_changes","delta")
                        if k in (e.get("revision_comparison") or {})},
                    "exploration_outcome":{k:(e.get("exploration_outcome") or {}).get(k)
                        for k in ("outcome","stagnant_attempts","observed_delta")
                        if k in (e.get("exploration_outcome") or {})}}
                    for e in self.events if e.get("result_feedback")][-6:]}
            parent_input=None;evidence=None;parents=()
            if parent:
                key=parent.record["candidate_digest"];self.revision_counts[key]+=1
                event.update(candidate_digest=key,parent_ids=[key])
                runtime=getattr(getattr(self.e,"local",self.e),"runtime_workloads",{}).get(key)
                pb=evolution_block(parent.individual,runtime,preserve_boundaries=True)
                parent_input=request_program_input(pb,runtime.metadata.get("initial_delay_cycles",parent.individual.initial_wait) if runtime is not None else parent.individual.initial_wait)
                trace=self.e.trace_for(key)
                evidence=execution_feedback(trace,pb,parent.record,include_lifecycle=
                    self.exploration_enabled() and spec.get("relation_unit_revision",False))
                transfer=next((e["interaction_transfer"] for e in reversed(self.events)
                    if e.get("candidate_digest")==key and e.get("interaction_transfer")),None)
                if transfer:evidence["interaction_transfer"]=transfer
                if transfer:evidence["cross_parent_overlap"]=fragment_overlap(trace,pb)
                integration=next((e for e in reversed(self.contractions) if key in {e.get("direct"),e.get("bridged")}),None)
                if integration:evidence["integration_outcome"]={k:integration.get(k) for k in (
                    "direct_preserves_behavior","bridge_preserves_behavior","end_reason","target_precondition",
                    "refresh_entry_window","state_after_verified","bridge_operations")}
                evidence["revision_chain"]=self.program_revision_chain(key)
                previous=next((x["revision_comparison"] for x in reversed(self.events)
                    if x.get("candidate_digest")==key and "revision_comparison" in x),None)
                if previous:evidence["previous_revision"]=previous
                parents=(key,)
                checked_reads={x["label"] for x in evidence.get("read_outcomes",[]) if x.get("checked_beats",0)>0}
                evidence["protected_data_path_labels"]=sorted(
                    checked_read_path_labels(parent_input,checked_reads,self.feature_limits) or ())
            goal=None
            if self.exploration_enabled():
                # The exact parent is already supplied separately. Other full
                # programs remain available through the saved-evidence query.
                if parent_input is not None:
                    if spec.get("relation_unit_revision",False):
                        from .relations import request_units
                        from .llm_proposals import resolve_program_inputs
                        parent_input=resolve_program_inputs(parent_input,trace,preserve_checked_order=True,
                            feature_limits=self.feature_limits)
                        context["relation_unit_revision"]=True
                        context["editable_units"]=[{"labels":[pb.requests[i].label for i in unit]} for unit in request_units(pb)]
                    context["executed_examples"]=[{k:v for k,v in x.items() if k!="program"}
                        for x in context["executed_examples"]]
                anchors=self.cross_anchors(transfer,parent_input) if transfer else []
                cross_groups=anchors if len(anchors)==2 and all(anchors) else []
                origin=transfer.get("origin",parents[0]) if cross_groups else None
                latest_goals={}
                for saved in getattr(self,"exploration_memory",[]):
                    if saved.get("request_groups") and (not cross_groups or saved.get("goal_origin")!=origin
                        or any(not set(g)<=set(pool) for g,pool in zip(saved["request_groups"],cross_groups))):
                        continue
                    latest_goals[exploration_goal_identity(saved)]=saved
                context["exploration_memory"]=list(latest_goals.values())
                context["current_goal"]=getattr(self,"exploration_goals",{}).get(parents[0]) if parents else None
                if context["current_goal"] and (exploration_goal_identity(context["current_goal"]) not in latest_goals
                        or not exploration_goal_can_continue(context["current_goal"])):
                    context["current_goal"]=None
                if evidence is not None and context["current_goal"]:
                    evidence["goal_measurement"]=self.exploration_evidence(context["current_goal"],parents[0],evidence)
                available=list(dict.fromkeys([*parents,*[x["candidate_digest"] for x in context["executed_examples"]],
                    *[g["candidate_digest"] for g in context["exploration_memory"] if g.get("candidate_digest") in self.replays]]))
                context["available_evidence"]=available
                if transfer:
                    context["cross_parent_exploration"]={
                        "parents":transfer.get("parents",[]),
                        "request_groups":cross_groups,
                        "selected_interactions":[{k:g.get(k) for k in
                            ("parent","target_transition","anchor_labels","window_ck","observed_in_child")}
                            for g in transfer.get("goals",[])],
                        "child_overlap":fragment_overlap(trace,pb)}
                    evidence["cross_parent_context"]=[]
                    for side,selected_goal in enumerate(transfer["goals"]):
                        source_key=selected_goal.get("parent")
                        if source_key not in self.replays:continue
                        source_trace=self.e.trace_for(source_key)
                        occurrences={};witnesses={}
                        transition_tokens(source_trace,witnesses=witnesses,occurrences=occurrences)
                        token=selected_goal.get("target_transition")
                        choices=occurrences.get(token,[])
                        witness=witnesses.get(token,set())
                        occurrence=next((x for x in choices if set(x["request_ids"])==witness),choices[0] if choices else None)
                        if occurrence:
                            occurrence={**occurrence,"window_ck":list(map(request_plan_clock(source_trace),occurrence["window_ck"]))}
                        query={"candidate_digest":source_key,"kinds":["RD","WR","ACT","PRE","REF","queue"],
                            "offset":0}
                        window=(occurrence or {}).get("window_ck") or selected_goal.get("window_ck")
                        if window:query.update(start_ck=window[0],end_ck=window[1])
                        observed=self.exploration_query(query)
                        source_program=observed.get("program") or {}
                        # Keep predecessors as editing context, not as witnesses.
                        source_requests=source_program.get("requests",[])
                        by_label={r["label"]:r for r in source_requests}
                        needed={r for r in by_label if f"p{side}-{r}" in anchors[side]}
                        while True:
                            dependencies={label for name in needed for label,_ in by_label[name].get("dependencies",[])}
                            expanded=needed|dependencies
                            if expanded==needed:break
                            needed=expanded
                        source_program={"requests":[r for r in source_requests if r["label"] in needed]}
                        evidence["cross_parent_context"].append({"parent":source_key,"target_transition":token,
                            "observed_in_child":selected_goal.get("observed_in_child"),
                            "occurrence":occurrence,"events":observed.get("events",[]),
                            "program":source_program,"child_request_labels":[
                                {"parent_label":r["label"],"child_label":f"p{side}-{r['label']}"}
                                for r in source_program.get("requests",[])
                                if f"p{side}-{r['label']}" in anchors[side]]})
                for plan_attempt in range(2):
                    goal,plan_call=self.llm_client.plan_exploration(context,parent=parent_input,evidence=evidence)
                    plan_call["proposal"]=goal
                    self.record_call(plan_call)
                    proposed_goals=goal.get("candidates",[goal])
                    usable=[];reasons=[];identities=set()
                    measured_questions=[g for g in context["exploration_memory"]
                        if g.get("outcome") in {"progress","no_progress","reached"}]
                    for proposed in proposed_goals:
                        try:
                            proposed=dict(proposed)
                            if cross_groups:
                                proposed["goal_origin"]=origin
                            elif parents and not proposed.get("continue_goal_id"):
                                current=getattr(self,"exploration_goals",{}).get(parents[0])
                                identity=exploration_goal_identity(proposed)
                                proposed["goal_origin"]=(current.get("goal_origin",parents[0])
                                    if current and exploration_goal_identity(current)==identity else parents[0])
                            proposed=self.exploration_goal(proposed,context["exploration_memory"])
                            if cross_groups:
                                self.validate_cross_goal(proposed,cross_groups)
                            identity=exploration_goal_identity(proposed)
                            if identity in identities:continue
                            identities.add(identity)
                            previous=next((g for g in reversed(getattr(self,"exploration_memory",[]))
                                if exploration_goal_identity(g)==identity),None)
                            if previous and not exploration_goal_can_continue(previous):
                                raise ValueError("exploration measurement already completed or stagnant; choose a different event relationship or observation")
                            baseline=(evidence or {}).get("summary",{}).get(proposed["metric"])
                            if proposed["metric"] in {"event_sequence_occurrences","interaction_observed"} or proposed.get("request_groups"):
                                baseline=self.exploration_measure(proposed,parents[0]) if parents else None
                            proposed={**proposed,"baseline":baseline}
                            if isinstance(baseline,(int,float)) and (baseline>=proposed["target"] if proposed["direction"]=="increase" else baseline<=proposed["target"]):
                                detail={"metric":proposed["metric"],"value":baseline,"target":proposed["target"]}
                                if proposed.get("metric")=="event_sequence_occurrences":
                                    detail["matching_windows"]=self.exploration_measure(proposed,parents[0],diagnostic=True).get("matching_windows",[])
                                raise ValueError("exploration target already satisfied by this parent: "+json.dumps(detail,sort_keys=True))
                            # Continue measured progress; otherwise prefer the candidate
                            # that explores a behavior relation least represented so far.
                            if previous is None:
                                continuation_rank=1
                            elif previous.get("outcome")=="progress" and previous.get("new_coverage",0)>0:
                                continuation_rank=0
                            elif previous.get("outcome")=="progress":
                                continuation_rank=2
                            else:
                                continuation_rank=1
                            distance=min((exploration_goal_distance(proposed,saved)
                                for saved in measured_questions),default=0)
                            usable.append((continuation_rank,-distance,len(usable),proposed))
                        except ValueError as exc:
                            reasons.append(str(exc))
                    if usable:break
                    reason="; ".join(dict.fromkeys(reasons)) or "no distinct executable exploration question"
                    if plan_attempt:raise ValueError(reason)
                    # Correct the same task once using actual admission results.
                    context={**context,"recent_program_errors":[
                        *context.get("recent_program_errors",[]),
                        {"reason":reason,"proposal":goal}]}
                support=self.exploration_support([item[3] for item in usable])
                goal=min(usable,key=lambda item:(item[0],
                    support[exploration_goal_identity(item[3])],*item[1:3]))[3]
                event["exploration_plan"]=goal
                goal_validated=True
                context["exploration_plan"]=goal
                if evidence is not None:
                    evidence["goal_measurement"]=self.exploration_evidence(goal,parents[0],evidence)
                if goal.get("query"):
                    result=self.exploration_query(goal["query"]) if goal["query"]["candidate_digest"] in available else {"error":"candidate not in available_evidence"}
                    context["queried_evidence"]=result;event["evidence_query"]=result
            proposal,call=self.llm_client.propose_program(context,parent=parent_input,evidence=evidence)
            self.record_call(call);self.llm_records[-1]["proposal"]=proposal;event.update(proposal=proposal,call=call,parent_program=parent_input,execution_evidence=evidence)
            if parent_input is not None:
                checked_reads={x["label"] for x in evidence.get("read_outcomes",[]) if x.get("checked_beats",0)>0}
                validate_checked_read_contract(parent_input,proposal,checked_reads,self.feature_limits,
                    require_data_order=bool(context.get("relation_unit_revision",False)),
                    initializing_writes={x["label"]:x.get("initializing_writes",[])
                        for x in evidence.get("read_outcomes",[]) if x.get("checked_beats",0)>0})
            c=compile_request_program(proposal,max_requests=self.e.max_requests,bank_count=self.bank_count,
                feature_limits=self.feature_limits,max_total_gap=context["execution_limits"]["max_total_gap_ck"])
            child_input=request_program_input(c.block,c.initial_wait)
            if goal and goal.get("request_groups"):
                retained={r["label"] for r in child_input["requests"]}
                if any(not set(g)<=retained for g in goal["request_groups"]):
                    raise ValueError("revision removed or renamed a request participating in the selected joint goal")
            if parent_input is not None and request_program_execution_key(parent_input)==request_program_execution_key(child_input):
                if goal:event["exploration_outcome"]=self.exploration_outcome(goal,key,{**evidence,"status":"unchanged_input"},parent_key=key)
                event.update(status="unchanged_input",candidate_digest=key,parent_ids=parents,
                    result_feedback=evidence,revision_comparison=revision_comparison(parent_input,child_input,evidence,evidence))
                if context.get("relation_unit_revision"):
                    event["revision_comparison"]["attempted_edits"]=call["revision_patch"].get("edits",[])
                self.program_errors.append({"reason":"unchanged_input: revise executable timing, requests, resources or dependencies; prose and label edits do not change execution", "proposal":proposal})
                self.events.append(event)
                return event
            workload=request_program_workload(c.block,c.initial_wait)
            ind=Individual(workload.blocks,mode="blocks" if workload.metadata["drain_block_boundaries"] else "stream",
                initial_wait=c.initial_wait,parent_ids=parents,operator=event["operator"],
                boundary_waits=tuple(workload.metadata["block_boundary_waits_ck"]))
            record,trace=self.observe(ind,event["operator"])
            actual_status=self.e.records[-1]["status"]
            new_coverage=len(self.e.records[-1].get("discovery_new_public_ids",[]))
            feedback=execution_feedback(trace,c.block,record,include_lifecycle=
                self.exploration_enabled() and spec.get("relation_unit_revision",False))
            if goal:feedback["goal_measurement"]=self.exploration_evidence(goal,record["candidate_digest"],feedback)
            event["result_feedback"]=feedback
            if goal:event["exploration_outcome"]=self.exploration_outcome(goal,record["candidate_digest"],
                {**feedback,"status":actual_status},parent_key=parents[0] if parents else None,
                new_coverage=new_coverage)
            if parent_input is not None:
                event["revision_comparison"]=revision_comparison(parent_input,
                    request_program_input(c.block,c.initial_wait),evidence,feedback)
                if context.get("relation_unit_revision"):
                    event["revision_comparison"]["attempted_edits"]=call["revision_patch"].get("edits",[])
                if goal:
                    event["exploration_outcome"]["observed_delta"]=event["revision_comparison"]["delta"]
                    event["exploration_outcome"]["interaction_changes"]=event["revision_comparison"]["interaction_changes"]
                    event["exploration_outcome"]["data_check_changes"]=event["revision_comparison"]["data_check_changes"]
                if transfer:
                    actual=transition_tokens(trace)
                    event["interaction_transfer"]={**{k:v for k,v in transfer.items()
                        if k!="new_transitions_vs_parents"},
                        "origin":transfer.get("origin",key),"revised_from":key,"status":actual_status,
                        "new_transitions_vs_previous_revision":sorted(actual-transition_tokens(self.e.trace_for(key))),
                        "actual_overlap":fragment_overlap(trace,c.block),
                        "goals":[{**g,"observed_in_child":g["target_transition"] in actual}
                            for g in transfer["goals"]],
                        "new_public_ids":record.get("discovery_new_public_ids",[])}
            if record.get("new_true_evaluations"):
                self.revision_depth[record["candidate_digest"]]=1+self.revision_depth.get(parents[0],0) if parents else 0
            event.update(status=actual_status,candidate_digest=record["candidate_digest"],parent_ids=parents)
            if actual_status=="duplicate":
                self.program_errors.append({"reason":"duplicate_input: this executable program already ran; its cached result was reused with zero new simulation. Keep useful behavior but change executable addresses, timing, operations or dependencies to explore a different execution; prose and label changes do not count.",
                    "candidate_digest":record["candidate_digest"],"proposal":proposal})
        except BudgetExceeded:raise
        except Exception as exc:
            if getattr(exc,"call",None):self.record_call(exc.call)
            event.update(status="proposal_rejected",reason=str(exc));self.proposal_rejections.append(dict(event))
            failed=event.get("proposal") or (getattr(exc,"call",None) or {}).get("revision_patch")
            self.program_errors.append({"reason":str(exc),"proposal":failed,
                **({"proposal_digest":digest(failed)} if failed else {})})
            if goal_validated:
                event["exploration_outcome"]=self.exploration_outcome(goal,parents[0] if parents else None,
                    {"status":"proposal_rejected","summary":{}},parent_key=parents[0] if parents else None)
        self.events.append(event)
        return event

    def crossover_parents(self):
        """Select complementary material without repeatedly crossing one pair."""
        entries=self.archive.entries
        if len(entries)<2:
            p=self.archive.parent(self.rng)
            return p,p
        tried=getattr(self,"crossover_pairs_tried",set())
        def pair_key(a,b):
            return tuple(sorted((a.record["candidate_digest"],b.record["candidate_digest"])))
        eligible=[a for a in entries if any(a is not b and pair_key(a,b) not in tried for b in entries)]
        if not eligible:
            tried=set();eligible=list(entries)
        # Archive selection keeps its behavior-diversity policy. Complementarity
        # is normalized so a large donor does not always win by raw set size.
        p=self.archive.parent(self.rng,eligible=eligible)
        choices=[b for b in entries if b is not p and pair_key(p,b) not in tried]
        if self.variant!="no_mo":
            def score(q):
                coverage=2*min(len(p.hits-q.hits),len(q.hits-p.hits))/max(1,len(p.hits|q.hits))
                transitions=len(p.tokens ^ q.tokens)/max(1,len(p.tokens|q.tokens))
                return coverage,transitions
            scored=[(q,score(q)) for q in choices]
            choices=[q for q,value in scored if not any(
                all(a>=b for a,b in zip(other,value)) and any(a>b for a,b in zip(other,value))
                for _,other in scored)]
        q=self.rng.choice(choices)
        tried.add(pair_key(p,q));self.crossover_pairs_tried=tried
        return p,q

    def proposal(self,operator):
        if self.peer_policy is not None:
            return self.peer_proposal()
        if operator in {"llm_proposal", "llm_evolution"}:
            if self.llm_client is not None:
                return self.llm_proposal(evolutionary=(operator == "llm_evolution"))
            operator = "relation_mutation"
        if operator=="bridge":
            pairs=self.composition_pairs()
            if not pairs:
                self.bridge_skips["no_compatible_archive_pair"]+=1
                return
            eligible=[p for p in self.archive.entries if any(left is p for left,right in pairs)]
            p=self.archive.parent(self.rng,eligible=eligible)
            scored=[(self.composition_pair_score(p,q),q) for left,q in pairs if left is p]
            frontier=[q for score,q in scored if not any(
                all(a>=b for a,b in zip(other,score)) and any(a>b for a,b in zip(other,score))
                for other,_ in scored)]
            q=self.rng.choice(frontier)
            return self.compose(self.merge_material(p),self.merge_material(q),whole_donor=True,targets=(p,q))
        from .relations import random_program, mutate_request_program, combine_programs
        if operator=="relation":
            # Alternate local streams with the broad sampling used for initialization.
            local = (self.variant in VARIANTS and self.feature_limits.get("axi", False)
                     and self.operator_stats[operator]["attempts"] % 2 == 0)
            child = random_program(self.rng, self.rng.choice(self.settings["sampling"]["lengths"]),
                                   self.feature_limits, causal=self.variant!="R0", local=local)
            return self.observe(Individual((child,),mode="stream",operator=operator))
        if operator=="crossover":
            p,q=self.crossover_parents()
        else:
            p=self.archive.parent(self.rng);q=p
        if operator in {"contraction","shrink"}:
            material=self.merge_material(p)
            key=material.record["candidate_digest"]
            tried={e.get("compression_action") for e in self.shrink_events if e.get("material",e["parent"])==key
                and e.get("status")!="no_cost_or_packing_opportunity"}
            choices=[c for c in compression_candidates(material.individual,operator,
                getattr(self.e,"minimum_context_requests",1),1 if self.platform=="ramulator2" else 4) if c[0] not in tried]
            input_key=getattr(self.e,"execution_input_key",None)
            parent_input_key=input_key(material.individual) if input_key else None
            useful=[]
            for action,child,resets in choices:
                equivalent=parent_input_key is not None and input_key(child)==parent_input_key
                # Fixed windows cannot get cheaper merely by draining earlier.
                # Such reductions instead prepare smaller integration material.
                purpose="replay_saving" if resets else "integration_material"
                if equivalent:
                    self.shrink_events.append({"parent":p.record["candidate_digest"],"material":key,
                        "compression_action":action,"status":"equivalent_driver_input",
                        "retains_coverage":False,"retains_behavior":False,"launches":0})
                else:
                    opportunity=self.compression_opportunity(material,child,resets)
                    if opportunity:
                        useful.append((action,child,resets,purpose,opportunity))
                    else:
                        self.shrink_events.append({"parent":p.record["candidate_digest"],"material":key,
                            "compression_action":action,"status":"no_cost_or_packing_opportunity",
                            "retains_coverage":False,"retains_behavior":False,"launches":0})
            choices=useful
            if not choices:return
            # Reset removal can reduce paid replay cost; other reductions create
            # packing space and receive efficiency credit only through a later merge.
            priority=max(bool(c[2]) for c in choices)
            action,child,removed_resets,compression_purpose,opportunity=self.rng.choice([c for c in choices if bool(c[2])==priority])
            child=replace(child,parent_ids=(p.record["candidate_digest"],),operator=operator)
            r,t=self.observe(child,"context_contraction")
            hits={h["point_id"] for h in r.get("point_hits",[]) if h["hit"]}
            def waits(ind):return ind.initial_wait+sum(ind.boundary_waits)+sum(req.gap or 0 for req in requests(ind))
            self.shrink_events.append({"parent":p.record["candidate_digest"],"child":r["candidate_digest"],
                "material":key,"compression_action":action,"removed_resets":list(removed_resets),
                "compression_purpose":compression_purpose,
                "estimated_opportunity":opportunity,
                "status":r["status"],"full_requests":len(requests(material.individual)),"short_requests":len(requests(child)),
                "full_wait_ck":waits(material.individual),"short_wait_ck":waits(child),
                "full_replay_cycles":material.record.get("standalone_replay_cycles"),
                "short_replay_cycles":r.get("standalone_replay_cycles"),
                "full_completion_cycles":material.record.get("completion_cycles"),
                "short_completion_cycles":r.get("completion_cycles"),
                "retained_ids":sorted(p.hits & hits) if r["status"]=="accepted" else [],
                "retains_coverage":r["status"]=="accepted" and p.hits<=hits})
            reference={**material.record,"suffix_request_start":0,"suffix_request_count":len(requests(material.individual)),"suffix_boundary_cycle":0}
            shortened={**r,"suffix_request_start":0,"suffix_request_count":len(requests(child)),"suffix_boundary_cycle":0}
            contract=compression_contract(behavior_contract(reference,self.e.trace_for(key)),removed_resets)
            preserved=preserves_behavior(contract,shortened,t)
            self.shrink_events[-1]["retains_behavior"]=preserved
            self.shrink_events[-1]["replacement"]=self.accept_replacement((p,),r,t,preserved)
            return r,t
        if operator=="crossover":
            left,left_goal=self.interaction_fragment(p,q)
            right,right_goal=self.interaction_fragment(q,p)
            child=combine_programs(left,right,self.rng.randrange(1<<30),self.e.max_requests,feature_limits=self.feature_limits,align_interactions=True)
        else:
            feature_limits={**self.feature_limits,"traffic_window_ck":max(1,self.e.horizon-p.individual.initial_wait)}
            child=mutate_request_program(evolution_block(p.individual),self.rng.randrange(1<<30),feature_limits,
                action="direction" if operator=="concrete_mutation" else None,max_requests=self.e.max_requests)
        result=self.observe(Individual((child,),mode="stream",initial_wait=p.individual.initial_wait,
            operator=operator,parent_ids=(p.record["candidate_digest"],q.record["candidate_digest"]) if operator=="crossover" else (p.record["candidate_digest"],)))
        if operator=="crossover":
            r,t=result;actual=transition_tokens(t)
            goals=[left_goal,right_goal]
            self.events[-1]["interaction_transfer"]={"parents":[p.record["candidate_digest"],q.record["candidate_digest"]],
                "alignment":child.metadata.get("interaction_alignment"),
                "resource_binding":child.metadata.get("fragment_binding"),
                "actual_overlap":fragment_overlap(t,child),
                "goals":[{**g,"observed_in_child":g["target_transition"] in actual} for g in goals],
                "new_transitions_vs_parents":sorted(actual-(p.tokens|q.tokens)),
                "new_public_ids":r.get("discovery_new_public_ids",[]),
                "status":r["status"]}
        return result
    def compression_opportunity(self, parent, child, removed_resets):
        """Spend compression probes on replay overhead or an existing packing gap."""
        if removed_resets and parent.record.get("standalone_replay_cycles",0)>self.e.horizon:
            return {"kind":"reset_overhead","maximum_saving_ck":parent.record["standalone_replay_cycles"]-self.e.horizon}
        before=len(requests(parent.individual));after=len(requests(child))
        maximum=self.e.protocol.get("bridge",{}).get("max_context_requests",64)
        for other in self.archive.entries:
            if other.record["candidate_digest"]==parent.record["candidate_digest"]:continue
            count=other.record["request_count"]
            if after<before and ((after<=maximum<before and after+count<=self.e.max_requests) or
                    (after+count<=self.e.max_requests<before+count)):
                return {"kind":"request_packing","other":other.record["candidate_digest"],
                    "before_requests":before+count,"after_requests":after+count}
        return None

    def merge_material(self, parent):
        """Reuse already checked compressions before considering the full parent."""
        candidates=[parent]
        for event in self.shrink_events:
            if event["parent"]!=parent.record["candidate_digest"] or not event.get("retains_coverage") or not event.get("retains_behavior"):continue
            ind,record=self.replays[event["child"]]
            runtime=getattr(getattr(self.e,"local",self.e),"runtime_workloads",{}).get(event["child"])
            if runtime is not None:
                ind=replace(ind,blocks=runtime.blocks,mode="blocks" if runtime.metadata.get("drain_block_boundaries") else "stream",
                    suffix=None,bridge=False,budget=None,reference_entry_policy="drained",boundary_waits=reusable_boundary_waits(runtime,self.e.trace_for(event["child"])))
            candidates.append(member(ind,record,self.e.trace_for(event["child"])))
        return min(candidates,key=lambda m:(m.record["standalone_replay_cycles"],m.record["completion_cycles"],m.record["request_count"]))

    def composition_budget_reason(self, blocks):
        """Check declared action limits before spending a composition probe."""
        limit=getattr(self,"feature_limits",{}).get("max_runtime_resets")
        resets=sum(len(b.metadata.get("reset_after_requests",())) for b in blocks)
        if limit is not None and resets>limit:
            return "composition_reset_budget"
        return None

    def composition_pairs(self):
        """Select only unused pairs expressible by the active boundary driver."""
        eligible=[];materials={};blocks={}
        for entry in self.archive.entries:
            material=self.merge_material(entry)
            block=evolution_block(material.individual)
            if self.platform != "ramulator2" and not self.feature_limits.get("axi") and any(r.source_id or r.burst_length!=1 for r in block.requests):
                continue
            eligible.append(entry)
            materials[entry.record["candidate_digest"]]=material.record
            blocks[entry.record["candidate_digest"]]=block
        return [(p,q) for p in eligible for q in eligible if p is not q and
                self.composition_budget_reason((blocks[p.record["candidate_digest"]],blocks[q.record["candidate_digest"]])) is None and
                (materials[p.record["candidate_digest"]]["candidate_digest"],materials[q.record["candidate_digest"]]["candidate_digest"]) not in self.composition_attempts and
                materials[p.record["candidate_digest"]]["request_count"]<=self.e.protocol.get("bridge",{}).get("max_context_requests",64) and
                materials[p.record["candidate_digest"]]["request_count"]+materials[q.record["candidate_digest"]]["request_count"]<=self.e.max_requests]

    def composition_pair_score(self, parent, donor):
        """Rank complementary pairs by observed entry-restoration cost."""
        from .execution import planning_state
        parent=self.merge_material(parent);donor=self.merge_material(donor)
        cache=getattr(self,"composition_score_cache",None)
        if cache is None:self.composition_score_cache=cache={}
        key=(parent.record["candidate_digest"],donor.record["candidate_digest"])
        if key in cache:return cache[key]
        summaries=getattr(self,"composition_entry_cache",None)
        if summaries is None:self.composition_entry_cache=summaries={}
        def summary(member):
            key=member.record["candidate_digest"]
            if key not in summaries:
                observed=self.e.trace_for(key)
                if observed is None:summaries[key]=None
                else:
                    end=member.record.get("completion_cycles")
                    state=planning_state(observed,end if end is not None else observed.payload_cycles)
                    # Pair admission reuses the complete donor, including its setup.
                    # Its entry is evaluation start, not an old internal suffix cut.
                    entry=0
                    target,_=suffix_projection(observed,evolution_block(member.individual),entry)
                    contract=behavior_contract({**member.record,"suffix_request_start":0,
                        "suffix_request_count":len(requests(member.individual)),"suffix_boundary_cycle":entry},observed)
                    needed={str(s[1]) for s in contract["services"]} if contract else set(target.fields["bank_rows"])
                    summaries[key]=(state,{b:r for b,r in target.fields["bank_rows"].items() if b in needed})
            return summaries[key]
        left,right=summary(parent),summary(donor)
        cost=0.;mismatches=0
        if left is not None and right is not None:
            state=left[0];rows=right[1]
            close=False
            for bank,row in rows.items():
                current=state.banks[int(bank)]["row"]
                if current==row:continue
                mismatches+=1
                if row is None:close=True
                else:cost+=state.timings.get("nRP",0)+state.timings.get("nRCD",0)
            if close:
                period=state.timings.get("nREFI",0)
                due=state.last_refresh_cycle+period if state.last_refresh_cycle is not None else state.cycle+period
                cost+=max(0,due-state.cycle)+state.timings.get("nRFC",0)
        complement=len(donor.hits-parent.hits) if self.variant!="no_mo" else 0
        novelty=len(donor.tokens-parent.tokens) if self.variant!="no_mo" else 0
        # Estimates choose trials; they never certify or reject behavior retention.
        score=(complement,novelty,-cost,-mismatches)
        cache[key]=score
        return score

    def choose_operator(self):
        rng=getattr(self,"allocation_rng",self.rng)
        available=list(OPERATORS)
        if self.variant in DEVELOPMENT_ROUTES:
            available=["relation"] if self.variant=="R0" else ["relation","relation_mutation","concrete_mutation","contraction","shrink"]
            if self.variant in {"R2","R3"}:available.append("llm_proposal")
            if self.variant=="R3":available.append("llm_evolution")
        if not self.llm_enabled or self.llm_budget_reason():available=[o for o in available if not o.startswith("llm_")]
        if self.variant=="no_contraction":available=[o for o in available if o not in {"contraction","shrink"}]
        spent=sum(r.get("charged_cycles",0) for r in self.e.records if r.get("purpose") in {"bridge_reference","context_probe","bridge_candidate"})
        config=self.e.protocol.get("operator_allocation",{})
        if spent>=config.get("bridge_budget_fraction",.30)*self.e.limit*getattr(self,"cost_window",self.e.horizon):
            available=[o for o in available if o!="bridge"]
        untried=[o for o in available if not self.operator_stats[o]["attempts"]]
        if untried:return rng.choice(untried)
        if rng.random()<config.get("exploration_probability",.15):return rng.choice(available)
        total=sum(s["attempts"] for s in self.operator_stats.values())
        recent=getattr(self,"operator_events",[])[-config.get("reward_window",32):]
        def score(o):
            s=self.operator_stats[o];cost=max(s["attempts"],s["charged_cycles"]/self.e.horizon)
            samples=[event for event in recent if event["operator"]==o]
            if recent:
                # Recent utility tracks saturation; lifetime evidence controls
                # confidence. Leaving the window must not make a tried arm new.
                recent_cost=sum(max(1.,event["charged_cycles"]/self.e.horizon) for event in samples)
                utility=sum(event["gain"] for event in samples)/max(1.,recent_cost)
            else:utility=s["gain"]/cost
            return utility+config.get("ucb_exploration",.20)*math.sqrt(math.log(total+1)/cost)
        best=max(score(o) for o in available)
        return rng.choice([o for o in available if score(o)==best or abs(score(o)-best)<1e-12])

    def select_replay_suite(self):
        return select_search_suite(self.e.records,[i["id"] for i in self.e.model["items"]],
            maximum=self.e.protocol["search"].get("suite_max_workloads",8),replacements=self.replacements)

    def update_operator(self,operator,before_hits,before_tokens,before_launches,started,before_suite=None):
        new=self.covered-before_hits;tokens=self.observed_tokens-before_tokens
        family_gain=sum(1/self.archive.family_sizes[self.archive.items[p]["family"]] for p in new)
        # Global marginal discoveries drive allocation. Archive quality instead
        # describes each representative's own coverage, rarity and cost.
        efficiency_gain=0.;suite_efficiency_gain=0.
        accepted_replacements=[]
        if before_suite is not None:
            after_suite=self.select_replay_suite()
            before_cost=before_suite["estimated_standalone_replay_cycles"]
            after_cost=after_suite["estimated_standalone_replay_cycles"]
            if before_cost>0 and set(before_suite["public_union"])<=set(after_suite["public_union"]):
                suite_efficiency_gain=max(0.,(before_cost-after_cost)/before_cost)
            # A valid probe can improve ordinary greedy selection even if it
            # failed reuse. Credit that discovery normally; integration reward
            # belongs only to newly verified, accepted replacements.
            offset=before_suite.get("replacement_count",len(getattr(self,"replacements",())))
            accepted_replacements=getattr(self,"replacements",[])[offset:]
            accepted_replacements=[r for r in accepted_replacements if r.get("accepted")]
            parent_cost=sum(r["parent_replay_cycles"] for r in accepted_replacements)
            saved=sum(r["parent_replay_cycles"]-r["child_replay_cycles"] for r in accepted_replacements)
            if parent_cost>0:efficiency_gain=max(0.,saved/parent_cost)
        # Allocate discovery launches by marginal functional coverage. Transition
        # diversity still guides archive/parent selection; accepted replacement
        # savings remain a suite objective, not a substitute for discovery.
        coverage_gain=float(len(new))
        transition_gain=len(tokens)/(1+len(tokens))
        gain=coverage_gain
        launches=self.e.invocations-before_launches;wall=time.monotonic()-started
        launched_records=[r for r in self.e.records if r.get("new_true_evaluations")]
        charged=sum(r.get("charged_cycles",0) for r in launched_records[before_launches:])
        s=self.operator_stats[operator];s["attempts"]+=1;s["launches"]+=launches
        s["gain"]+=gain;s["charged_cycles"]+=charged;s["wall_seconds"]+=wall
        self.operator_events.append({"operator":operator,"new_public_ids":sorted(new),"new_transitions":len(tokens),
            "family_marginal_gain":family_gain,"efficiency_gain":efficiency_gain,
            "coverage_gain":coverage_gain,"transition_gain":transition_gain,
            "suite_efficiency_gain":suite_efficiency_gain,"accepted_replacement_count":len(accepted_replacements),
            "gain":gain,"launches":launches,"charged_cycles":charged,"wall_seconds":wall})
    def run(self):
        self.settings["initialization"]["count"] = native_initial_count(
            self.variant, self.settings["initialization"]["count"],
            self.mab.spec["arms"] if self.mab else 0)
        # External peers own their initialization. A shared random prefix would
        # attribute unrelated coverage to MCXplore or to an LLM peer.
        # Main-method initialization samples primitives; peers retain their own
        # request-feature initialization policies.
        if self.variant in (*VARIANTS,*DEVELOPMENT_ROUTES):
            from .relations import random_program
            from .baselines import Candidate
            initial_rng=getattr(self,"initial_rng",self.rng)
            initial=[Candidate(random_program(initial_rng,initial_rng.choice(self.settings["sampling"]["lengths"]),self.feature_limits,name=f"initial-{i}"))
                for i in range(self.settings["initialization"]["count"])]
        else:
            initial=initial_pool(self.seed,self.settings,preserve_input=True)
        initial_source=None
        if self.initial_pool_path:
            from .baselines import Candidate
            saved=json.loads(self.initial_pool_path.read_text())["candidates"]
            count=self.settings["initialization"]["count"]
            if len(saved)!=count:
                raise ValueError("saved initial pool count must match initial-count")
            initial=[Candidate(WorkloadIR.from_dict({"name":"saved-initial","blocks":[c["block"]]}).blocks[0],
                initial_wait=c.get("initial_wait",0)) for c in saved]
            initial_source={"path":str(self.initial_pool_path.resolve()),"sha256":sha(self.initial_pool_path)}
        write(self.e.directory/"initial_pool.json",{"digest":digest([c.as_dict() for c in initial]),"candidates":[c.as_dict() for c in initial],"source":initial_source,"initialization_policy":("saved_request_programs" if initial_source else "primitive_request_program" if self.variant in (*VARIANTS,*DEVELOPMENT_ROUTES) else "mab_arms_only" if self.variant == "MABFuzzStyleDDR" else "native_peer_only" if self.variant in {"Spec2CovStyleDDR", "VerilogReaderStyleDDR", "MCXplore", "LLMDirect", "LLMFeedback"} else "shared_method_pool")})
        warmup_count=min(len(initial),self.e.limit)
        self.initial_evaluated_count=warmup_count
        for i,c in enumerate(initial[:warmup_count]):
            ind=Individual((c.block,),mode="stream",initial_wait=c.initial_wait,operator="initial")
            r,t=self.observe(ind,"initial")
            if self.variant not in {"LLMDirect", "LLMFeedback", "NSGAII", "SingleObjectiveGA"}:self.corpus.observe(c,r)
            if self.genetic:self.genetic.observe(c,r,initial=True)
            if self.mab:self.mab.observe(i if i<10 else None,c,r,grow=False)
            if self.hscheduler and r.get("reward_eligible"):
                self.hscheduler.add_seed(member(ind,r,t))
            if self.e.invocations>=self.e.limit: break
        if self.variant in (*VARIANTS,*DEVELOPMENT_ROUTES) and self.llm_enabled and self.e.invocations<self.e.limit:
            self.llm_proposal()
        if self.genetic:self.genetic.survive()
        index=getattr(self,"resumed_attempts",0);stalled=0;adaptive_index=0;budget_stop=None
        # Baselines own a simple adaptive loop; the full method shares this
        # launch budget but dispatches its structured operators below. Attempts
        # that fail preflight do not consume a true evaluation, so cap them too.
        if self.variant in BASELINES:
            max_attempts=max(self.e.limit*8, self.e.limit+16)
            if self.variant == "MCXplore":
                from .mcxplore import test_plans
                mcxplore_plans = test_plans(self.e.max_requests,
                    min_requests=getattr(self.e,"minimum_context_requests",1))
            while self.e.invocations < self.e.limit and index < max_attempts:
                if self.variant in {"LLMDirect","LLMFeedback","Spec2CovStyleDDR","VerilogReaderStyleDDR"}:
                    budget_stop=self.llm_budget_reason()
                    if budget_stop:break
                before=self.e.invocations
                arm=None;reason=None;child=None;parent=None;pkey=None;kind=None
                if self.mab:
                    arm,reason=self.mab.select()
                    c=self.mab.propose(arm) if self.mab.arms[arm].pool or self.mab.arms[arm].pending else draw(self.rng,self.settings,preserve_input=True)
                elif self.hscheduler and self.hscheduler.seeds:
                    parent=self.hscheduler.select();pkey=parent.record["candidate_digest"];self.hselected[pkey]+=1;self.hscheduler.note_selected(parent)
                    kind=self.hscheduler.mutation_kind(parent)
                    child=h_scheduler_mutation(parent,kind,self.rng,self.settings,self.e.max_requests,self.hscheduler.last_mutation)
                    c=None
                elif self.variant in {"Spec2CovStyleDDR", "VerilogReaderStyleDDR"}:
                    event=self.proposal("peer_proposal")
                    stalled=stalled+1 if event.get("status")=="proposal_rejected" else 0
                    if stalled>=5:break
                    index+=1
                    continue
                elif self.variant in {"LLMDirect", "LLMFeedback"}:
                    from .llm_proposals import compile_direct_requests, LLMProposalError
                    try:
                        feedback = self.llm_execution_feedback() if self.variant == "LLMFeedback" else None
                        generation = {"sample_index": index, "campaign_seed": self.seed}
                        if self.variant == "LLMFeedback" and hasattr(self, "last_llm_generation_status"):
                            generation["previous_attempt_status"] = self.last_llm_generation_status
                        proposal,call=self.llm_client.direct_requests(self.program_context(),self.feature_limits,
                            execution_feedback=feedback,
                            min_requests=getattr(self.e,"minimum_context_requests",1), generation=generation)
                        self.record_call(call)
                        self.llm_records[-1]["proposal"]=proposal
                        c=compile_direct_requests(proposal,max_requests=self.e.max_requests,
                                                  bank_count=self.bank_count,feature_limits=self.feature_limits,
                                                  max_total_gap=self.program_context()["execution_limits"]["max_total_gap_ck"])
                        if self.variant=="LLMFeedback":c=replace(c,operator="llm_feedback")
                    except Exception as exc:
                        if isinstance(exc,LLMProposalError) and exc.call:self.record_call(exc.call)
                        self.proposal_rejections.append({"operator":self.variant,"reason":repr(exc)})
                        self.last_llm_generation_status = "invalid_output"
                        # Use the shared attempt bound for invalid tests. The
                        # model gets no rejected input or repair prompt.
                        index+=1
                        if isinstance(exc,LLMProposalError) and not (exc.call or {}).get("response_id"):break
                        continue
                    stalled=0
                elif self.genetic:
                    c=self.genetic.propose()
                elif self.variant=="MCXplore":
                    from .mcxplore import generate
                    from subprocess import TimeoutExpired
                    plan=mcxplore_plans[index % len(mcxplore_plans)]
                    try:
                        c=generate(self.e.directory/"generation"/f"proposal-{index:04d}",
                            self.platform,self.e.config,plan=plan,
                            seed=self.rng.randrange(1<<30))
                    except (ValueError,RuntimeError,TimeoutExpired) as exc:
                        self.proposal_rejections.append({"operator":"MCXplore","plan":plan["id"],"reason":repr(exc)})
                        index+=1
                        continue
                elif self.variant=="ConcreteRandom" or not self.corpus.entries: c=draw(self.rng,self.settings,preserve_input=True)
                else:
                    parent,rec=self.rng.choice(self.corpus.entries);c=mutate(parent,rec["candidate_digest"],self.rng,self.settings)
                if self.hscheduler and self.hscheduler.seeds and child is not None:
                    child_individual=replace(parent.individual,blocks=(child,),initial_wait=parent.individual.initial_wait,operator="hscheduler_"+kind,
                                             parent_ids=(pkey,))
                    r,t=self.observe(child_individual)
                    cm=member(child_individual,r,t) if r.get("new_true_evaluations") and r.get("reward_eligible") and t else None
                    feedback=self.hscheduler.update(parent,kind,cm) if r.get("new_true_evaluations") else {"updated":False,"reason":"duplicate_or_unlaunched"}
                    self.events[-1]["hscheduler"]={**feedback,"selected_count":self.hselected[pkey],"parent_coverage":len(parent.hits)}
                    if cm:self.corpus.covered.update(cm.hits)
                else:
                    if self.variant in {"LLMDirect", "LLMFeedback"}:
                        from .llm_proposals import request_program_workload
                        workload = request_program_workload(c.block,c.initial_wait)
                        individual = Individual(workload.blocks,mode="blocks" if workload.metadata["drain_block_boundaries"] else "stream",
                            initial_wait=c.initial_wait,operator=c.operator,parent_ids=c.parent_ids,
                            boundary_waits=tuple(workload.metadata["block_boundary_waits_ck"]))
                    else:
                        individual = Individual((c.block,),mode="stream",initial_wait=c.initial_wait,operator=c.operator,parent_ids=c.parent_ids)
                    r,t=self.observe(individual)
                    if self.variant in {"LLMDirect", "LLMFeedback"}:
                        self.last_llm_generation_status = self.e.records[-1]["status"]
                    if self.variant=="LLMFeedback":self.record_llm_execution(proposal,c.block,r,t)
                    if self.variant not in {"LLMDirect", "LLMFeedback", "NSGAII", "SingleObjectiveGA"}:self.corpus.observe(c,r)
                    if self.genetic:self.genetic.observe(c,r)
                if self.mab: self.events[-1]["mab"]={**self.mab.observe(arm,c,r),"selection":reason}
                index+=1
                if self.e.invocations==before and index>=max_attempts: break
            if self.genetic and self.genetic.offspring:self.genetic.survive()
        else:
            max_attempts=max(self.e.limit*8, self.e.limit+32)
            while self.e.invocations < self.e.limit and index < max_attempts:
                before=self.e.invocations
                if not self.archive.entries:
                    from .relations import random_program
                    child=random_program(self.rng,self.rng.choice(self.settings["sampling"]["lengths"]),self.feature_limits,causal=self.variant!="R0")
                    self.observe(Individual((child,),mode="stream",operator="primitive_cold_start"),"cold_start")
                    index+=1
                    continue
                operator=self.choose_operator();before_hits=set(self.covered);before_tokens=set(self.observed_tokens);started=time.monotonic()
                before_suite=self.select_replay_suite()
                before_suite={**before_suite,"replacement_count":len(getattr(self,"replacements",()))}
                parent_rng=self.rng
                self.rng=getattr(self,"operator_rngs",{}).get(operator,parent_rng)
                try:self.proposal(operator)
                except BudgetExceeded:break
                except (ValueError,Unsupported) as exc:
                    self.proposal_rejections.append({"operator":operator,"reason":str(exc)})
                finally:self.rng=parent_rng
                self.update_operator(operator,before_hits,before_tokens,before,started,before_suite)
                adaptive_index+=1;index+=1
                stalled = stalled + 1 if self.e.invocations == before else 0
                # Duplicate/unsupported candidates are recorded; this bound
                # prevents a degenerate operator stream from looping forever.
                if stalled >= max(16,self.e.limit*2): break
        search=self.e.summary();selection=select_search_suite(self.e.records,[i["id"] for i in self.e.model["items"]],maximum=self.e.protocol["search"].get("suite_max_workloads",8),replacements=self.replacements)
        final=self.evaluator_factory(self.variant,self.seed,self.out,limit=max(1,len(selection["candidate_digests"])),phase="final_suite",protocol_path=self.protocol_path,scope_freeze=self.scope_freeze);matches=[]
        for key in selection["candidate_digests"]:
            ind,record=self.replays[key];r,t=final.run(ind,"selected_suite_fresh");matches.append(r["status"]=="accepted" and r["trace_digest"]==record["trace_digest"])
        bridge_records=[r["bridge_plan"] for r in self.e.records if r.get("new_true_evaluations") and r.get("bridge_plan")]
        bridge_success=sum(bool(c["bridge_request_count"] or c["bridge_cycles"]) and c["state_after_verified"] and c["bridge_preserves_behavior"] and c.get("refresh_relations_preserved",not c.get("behavior_contract",{}).get("refresh_relations")) and c.get("bridge_launch_charged",False) for c in self.contractions)
        bridge_requests=sum(int(p.get("bridge_request_count", 0)) for p in bridge_records)
        bridge_cycles=sum(int(p.get("bridge_cycles", 0)) for p in bridge_records)
        status_counts=dict(Counter(r.get("status") for r in self.e.records))
        family_coverage=dict(Counter(self.archive.items[p]["family"] for p in self.covered if p in self.archive.items))
        suite_records=[r for r in final.records if r.get("purpose")=="selected_suite_fresh"]
        suite_coverage=sorted(set(h["point_id"] for r in suite_records if r["status"]=="accepted" for h in r.get("point_hits", []) if h.get("hit")))
        initial_digests=[r["candidate_digest"] for r in self.e.records if r["purpose"]=="initial" and r.get("new_true_evaluations")]
        result={"status":"completed" if all(matches) and (self.e.invocations==self.e.limit or budget_stop and bool(matches)) else "incomplete","method":self.variant,"seed":self.seed,
            "stop_reason":budget_stop or ("launch_budget" if self.e.invocations==self.e.limit else "search_stalled"),
            "scope":"v2 formal frozen comparison" if self.e.protocol.get("status")=="frozen_formal" else "v2 development",
            "evaluation_identity":self.e.freeze_hash,
            "scope_freeze_sha256":self.e.freeze_hash if self.e.protocol.get("status")=="frozen_formal" else None,
            "protocol_hash":sha(self.protocol_path),"search_accounting":search,"public_union":sorted(self.covered),"public_denominator":len(self.e.model["items"]),
            "archive":{"size":len(self.archive.entries),"capacity":self.archive.capacity,"updates":self.archive.updates,"evictions":self.archive.evictions,"cells":[list(e.cell) for e in self.archive.entries]},
            "operators":dict(self.counts),"operator_allocation":self.operator_stats,"operator_events":self.operator_events,
            "effective_limits":{"bridge":self.e.protocol.get("bridge",{}),"request_program":{
                "output_limit_source":self.e.protocol.get("llm_generation",{}).get("output_limit_source", "DDRCTRL_LLM_MAX_TOKENS"),
                "max_output_tokens":self.llm_client.max_tokens if self.llm_client else None,
                "search_stop":"real_launch_cap"}},
            "composition_events":self.composition_events,"shrink_events":self.shrink_events,"replacements":self.replacements,
            "failure_candidates":self.failure_candidates,
            "initial_pool_size":len(initial),"initial_evaluated":self.initial_evaluated_count,
            "actual_initial_candidate_digests":initial_digests,
            "request_program_context":getattr(self,"design_context",None),"llm_proposals":self.llm_records,"proposal_rejections":self.proposal_rejections,"llm_calls":len(self.llm_records),
            "exploration_memory":getattr(self,"exploration_memory",[]),
            "llm_total_latency_seconds":self.llm_latency,"llm_token_usage":dict(self.llm_tokens),"contractions":self.contractions,
            "peer_events":self.peer_policy.events if self.peer_policy else [],"reader_source_manifest":self.peer_policy.source_manifest if self.peer_policy else {},
            "hscheduler":{"events":[e.get("hscheduler") for e in self.events if e.get("hscheduler")],"unique_seed_count":len(self.hscheduler.seeds) if self.hscheduler else 0,"selected_seed_count":len(self.hselected)} if self.hscheduler else None,
            "family_coverage":family_coverage,"status_counts":status_counts,
            "bridge_accounting":{"attempts":sum(e.get("purpose")=="bridge_candidate" for e in self.events),"successes":bridge_success,"bridge_request_count":bridge_requests,"bridge_cycles":bridge_cycles,
                "reference_reuses":self.bridge_reference_reuses,"skips":dict(self.bridge_skips),
                "noop_already_satisfied":sum(p.get("legal",False) and not p.get("bridge_cycles",0) and not p.get("bridge_request_count",0) for p in bridge_records),
                "probe_cost_charged":sum(r.get("charged_cycles",0) for r in self.e.records if r.get("purpose") in {"context_probe","bridge_reference"})},
            "selection":selection,"suite_accounting":{**final.summary(),"workload_count":len(suite_records),"suite_public_coverage":len(suite_coverage),"suite_public_ids":suite_coverage,"suite_replay_wall_seconds":sum(r.get("wall_seconds",0) for r in suite_records),"suite_replay_request_count":sum(r.get("request_count",0) for r in suite_records)},"fresh_matches":matches,
            "llm_monetary_cost":None,"llm_pricing_note":"Endpoint pricing unspecified; tokens and latency reported, not a zero monetary cost."}
        if hasattr(self, "previous_suite_replays"):
            result["previous_suite_replay_accounting"] = self.previous_suite_replays
        if self.variant=="MCXplore":
            generations=[json.loads(p.read_text()) for p in sorted((self.e.directory/"generation").glob("*/generation.json"))]
            result["generation_accounting"]={"attempts":len(generations),
                "failures":sum(g["status"]!="generated" for g in generations),
                "wall_seconds":sum(g.get("generation_wall_seconds",0) for g in generations),
                "solver_wall_seconds":sum(g.get("solver_cost",{}).get("wall_seconds",0) for g in generations),
                "solver_cpu_seconds":sum(g.get("solver_cost",{}).get("user_seconds",0)+g.get("solver_cost",{}).get("system_seconds",0) for g in generations),
                "manifests":[str(p.relative_to(self.e.directory)) for p in sorted((self.e.directory/"generation").glob("*/generation.json"))]}
        if self.genetic:
            result["genetic_population"]={"size":len(self.genetic.entries),"capacity":self.genetic.size,
                "complete_generations":self.genetic.generation,
                "objectives":["coverage", "negative_completion_cycles", "negative_request_count"] if self.genetic.multiobjective else ["coverage"],
                "crossover_probability":self.genetic.crossover_probability,
                "survivors":[{"candidate_digest":r["candidate_digest"],"objectives":list(f)} for _,r,f in self.genetic.entries]}
        write(self.e.directory/"method_events.json",self.events);write(self.e.directory/"coverage_curve.json",self.curve);write(self.e.directory/"summary.json",result)
        return result
