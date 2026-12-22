"""Seeded relation programs with explicit geometry, mutation and re-decoding."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
import random

from ..addressing import decode, encode, physical_column
from ..ir import AddressRelation, RequestSpec, SemanticBlock, TimingPolicy


RELATIONS = ("concrete_random", "same_bank_same_row", "same_row_different_column", "hot_row_reuse",
             "same_bank_diff_row", "hit_conflict_hit", "bank_sweep", "same_bg", "different_bg",
             "bank_row_cross", "row_column_sweep", "read_write_turnaround", "refresh_bracket", "mixed")


@dataclass(frozen=True)
class RelationProgram:
    """Persistent DDR-level genotype carried alongside its concrete IR block."""

    components: tuple[str, ...]
    operation_pattern: tuple[str, ...]
    request_gaps: tuple[int, ...]
    maintenance_phase: str
    seed: int
    stride: int = 1
    # Half-open request ranges retain the relation constraints inherited from
    # each parent during crossover. A component label alone is not evidence.
    segments: tuple[tuple[int, int, str, int], ...] = ()

    def __post_init__(self):
        if not self.components or any(item not in RELATIONS for item in self.components):
            raise ValueError("relation program has unknown/empty components")
        if not self.operation_pattern or any(op not in {"READ", "WRITE"} for op in self.operation_pattern):
            raise ValueError("relation program operations must be READ/WRITE")
        if any(gap < 0 for gap in self.request_gaps) or self.stride < 1:
            raise ValueError("invalid relation-program timing")
        if self.maintenance_phase not in {"none", "early", "middle", "late", "periodic"}:
            raise ValueError("invalid maintenance phase")
        if any(start < 0 or stop <= start or relation not in RELATIONS or stride < 1
               for start, stop, relation, stride in self.segments):
            raise ValueError("invalid relation-program segment")

    def as_dict(self):
        return {"components": list(self.components), "operation_pattern": list(self.operation_pattern),
                "request_gaps": list(self.request_gaps), "maintenance_phase": self.maintenance_phase,
                "seed": self.seed, "stride": self.stride,
                "segments": [list(segment) for segment in self.segments]}


def relation_program(block: SemanticBlock) -> RelationProgram:
    params = dict(block.address_relation.parameters)
    components = tuple(params.get("components", (block.address_relation.relation,)))
    if components == ("concrete",):
        components = ("concrete_random",)
    ops = tuple(params.get("operation_pattern", tuple(r.op for r in block.requests)))
    gaps = tuple(params.get("request_gaps", tuple(r.gap or 0 for r in block.requests)))
    if len(ops) != len(block.requests) or len(gaps) != len(block.requests):
        raise ValueError("persistent relation genotype does not match concrete request stream")
    return RelationProgram(components, ops, gaps, params.get("maintenance_phase", "none"),
                           int(params.get("seed", 0)), int(params.get("stride", 1)),
                           tuple(tuple(item) for item in params.get("segments", ())))


def _persist(block: SemanticBlock, program: RelationProgram, requests: tuple[RequestSpec, ...]) -> SemanticBlock:
    if len(requests) != len(program.operation_pattern) or len(requests) != len(program.request_gaps):
        raise ValueError("genotype/phenotype request count mismatch")
    params = {"seed": program.seed, "stride": program.stride,
              "components": list(program.components), "operation_pattern": list(program.operation_pattern),
              "request_gaps": list(program.request_gaps), "maintenance_phase": program.maintenance_phase,
              "segments": [list(segment) for segment in program.segments]}
    # Pairwise relation segments are a different semantics from one global
    # template predicate, even when every segment happens to share one label.
    rel_name = "composite" if program.segments else program.components[0]
    # Address mutations may move a decoded coordinate beyond the parent's
    # original sampling domain. Persist the child's concrete domain alongside
    # its genotype; semantic constraints are checked independently below.
    coords = [decode(request.address) for request in requests]
    if rel_name == "composite":
        banks = tuple(sorted({bank for bank, _, _ in coords}))
        rows = tuple(sorted({row for _, row, _ in coords}))
        columns = tuple(sorted({column for _, _, column in coords}))
    else:
        # Ordered sweep domains and their stride are genotype, not a set of
        # currently observed coordinates. Re-sorting them silently changes
        # the meaning of bank_sweep/bank_row_cross.
        banks = block.address_relation.banks or tuple(sorted({bank for bank, _, _ in coords}))
        rows = block.address_relation.rows or tuple(sorted({row for _, row, _ in coords}))
        columns = block.address_relation.columns or tuple(sorted({column for _, _, column in coords}))
    components = tuple(dict.fromkeys(segment[2] for segment in program.segments)) or program.components
    result = replace(block, requests=requests,
                     address_relation=replace(block.address_relation, relation=rel_name,
                                              banks=banks, rows=rows, columns=columns,
                                              parameters={**params, "components": list(components)}))
    validate_block(result, allow_composite=(rel_name == "composite"))
    return result


def _pair_segments(requests: tuple[RequestSpec, ...]) -> tuple[tuple[int, int, str, int], ...]:
    coords = [decode(request.address) for request in requests]
    segments = []
    for index, (left, right) in enumerate(zip(coords, coords[1:])):
        relation = ("same_bank_same_row" if left[:2] == right[:2] else
                    "same_bank_diff_row" if left[0] == right[0] else
                    "same_bg" if left[0] // 4 == right[0] // 4 else "different_bg")
        segments.append((index, index + 2, relation, 1))
    if not segments:
        segments.append((0, 1, "concrete_random", 1))
    return tuple(segments)


def explicit_program(requests, *, name="request-program", metadata=None):
    """Persist observed relations without expanding a scenario or operation pattern."""
    requests = tuple(requests)
    segments = _pair_segments(requests)
    program = RelationProgram(tuple(dict.fromkeys(s[2] for s in segments)),
        tuple(r.op for r in requests), tuple(r.gap or 0 for r in requests), "none", 0, segments=segments)
    block = SemanticBlock(name, "request_program", requests, metadata=metadata or {})
    result = _persist(block, program, requests)
    validate_request_program(result)
    return result


def validate_request_program(block):
    from ..ir import WorkloadIR
    WorkloadIR(block.block_id, (block,))
    labels = {r.label: r for r in block.requests}
    for group in block.metadata.get("request_groups", ()):
        if not group or len(set(group)) != len(group) or any(x not in labels for x in group):
            raise ValueError("invalid request group references")
    for relation in block.metadata.get("request_relations", ()):
        if set(relation) != {"left", "right", "level", "equal"} or type(relation["equal"]) is not bool:
            raise ValueError("relations require left/right/level/equal")
        if relation["left"] not in labels or relation["right"] not in labels:
            unknown = sorted({relation[k] for k in ("left", "right") if relation[k] not in labels})
            raise ValueError("unknown address relation reference: " + repr(unknown) +
                "; endpoints must match labels in the returned requests; relation=" + repr(relation))
        level = relation["level"]
        if level not in {"address", "bank", "row", "bg"}:
            raise ValueError("unknown resource relation level")
        a, b = (decode(labels[relation[k]].address) for k in ("left", "right"))
        values = {"address": ((a, labels[relation["left"]].byte_offset), (b, labels[relation["right"]].byte_offset)), "bank": (a[0], b[0]),
                  "row": (a[:2], b[:2]), "bg": (a[0]//4, b[0]//4)}[level]
        if (values[0] == values[1]) != relation["equal"]:
            raise ValueError("explicit address relation is unsatisfied: " + str(relation))


def sample_coordinate(rng, size):
    """Mix uniform coordinates with the domain's first and last neighbors."""
    if size < 1:
        raise ValueError("coordinate domain must be nonempty")
    edges = sorted({0, min(1, size-1), max(0, size-2), size-1})
    return rng.choice(edges) if rng.random() < .25 else rng.randrange(size)


def _local_stream(rng, count, limits):
    """Walk a bounded working set, varying locality and issue order by phase."""
    geometry = (limits["banks"], limits["rows"], limits.get("columns", 128))
    while count:
        size = min(count, rng.choice((8, 16, 32)))
        count -= size
        base = tuple(rng.randrange(n) for n in geometry)
        spans = [rng.choice((1, 2, 4)) for _ in geometry]
        axis = rng.randrange(len(geometry))
        stride = rng.choice((1, 2, 4))
        order = rng.choice(("accepted", "completed"))
        for i in range(size):
            delta = (i * stride if j == axis else rng.randrange(span) for j, span in enumerate(spans))
            address = encode(*((x+d) % n for x, d, n in zip(base, delta, geometry)))
            yield address, order if i else None, i == size - 1


def random_program(rng, count, feature_limits, *, name="random-program", causal=True, local=False):
    """Incrementally sample primitive requests and optional causal reuse."""
    from .request_features import sample_axi_timing, sample_fault_mask, sample_byte_offset, source_width
    req, last = [], {}
    stream = _local_stream(rng, count, feature_limits) if local else None
    last_write = None
    for i in range(count):
        source = rng.randrange(feature_limits["sources"])
        width=source_width(feature_limits,source)
        order = None
        readback = False
        if stream is not None:
            # One beat keeps the chosen coordinate independent of AXI burst expansion.
            address, order, end = next(stream)
            if not order:
                last_write = None
            # Revisit a produced value without adding requests to the phase.
            readback = end and last_write is not None
            if readback:
                address = last_write
            offset, length = 0, 1
            reuse = (address, offset) in last
        elif causal and (reusable := [key for key in last if key[1]%max(1,width)==0]) and rng.random() < .5:
            reuse = True
            address, offset = rng.choice(reusable)
            length = last[(address,offset)][1]
        else:
            reuse = False
            address = encode(sample_coordinate(rng, feature_limits["banks"]),
                sample_coordinate(rng, feature_limits["rows"]), sample_coordinate(rng, feature_limits.get("columns",128)))
            offset = sample_byte_offset(rng,feature_limits,source)
            length = rng.choice(feature_limits["burst_lengths"])
        if length > 1:
            bank,row,column = decode(address)
            address = encode(bank,row,column & ~7)
        if not reuse and feature_limits.get("byte_offsets"):
            # Sample from the legal coordinate domain, including offset and
            # burst extent; never change a declared dependency address.
            from .request_features import validate_fault
            while True:
                try:
                    validate_fault(RequestSpec("READ",address,source_id=source,burst_length=length,byte_offset=offset),feature_limits)
                    break
                except ValueError:
                    bank=sample_coordinate(rng,feature_limits["banks"])
                    row=sample_coordinate(rng,feature_limits["rows"])
                    column=sample_coordinate(rng,feature_limits["columns"])
                    address=encode(bank,row,column & ~7 if length>1 else column)
        op = rng.choice(("READ", "WRITE"))
        if readback:
            op = "READ"
        elif local and op == "WRITE":
            last_write = address
        dependencies = ((last[(address,offset)][0], "completed"),) if reuse else ()
        if order and (not reuse or dependencies[0][0] != req[-1].label):
            dependencies += ((req[-1].label, order),)
        fields = {}
        if width and op == "WRITE":
            fields = {"write_data": rng.getrandbits(width*8),
                      "byte_enable": (1 << width)-1 if feature_limits.get("full_writes_only") or not reuse or rng.random()<.5 else rng.getrandbits(width)}
            if feature_limits.get("fault_codeword_bits"):
                fields["fault_xor_mask"] = sample_fault_mask(rng, feature_limits)
        req.append(RequestSpec(op, address, label=f"r{i}", source_id=source,
            burst_length=length,
            byte_offset=offset,
            axi_timing=sample_axi_timing(rng,feature_limits),
            auto_precharge=bool(feature_limits.get("auto_precharge") and rng.random()<.3),
            gap=rng.randrange(17) if rng.random()<.25 else 0, dependencies=dependencies, **fields))
        last[(address,offset)] = (f"r{i}",length)
    metadata = {"generation": "incremental_primitives"}
    if feature_limits.get("runtime_reset") and count>1:
        metadata["reset_after_requests"] = [rng.randrange(1,count)] if rng.random()<.4 else []
    if feature_limits.get("maintenance_kinds") and rng.random()<.5:
        metadata["maintenance_actions"]=[{"after_request":rng.choice(req).label,
            "delay_ck":4*rng.randrange(65),"kind":rng.choice(feature_limits["maintenance_kinds"])}]
    return explicit_program(req, name=name, metadata=metadata)


def request_units(block):
    """Connected editing units keep declared data and group references intact."""
    from .request_features import dependency_groups
    units = [set(g) for g in dependency_groups(block)]
    indices = {r.label: i for i, r in enumerate(block.requests)}
    units += [{indices[x] for x in group} for group in block.metadata.get("request_groups", ())]
    units += [{i} for i in range(len(block.requests))]
    merged = []
    for unit in units:
        for existing in list(merged):
            if existing & unit:
                unit |= existing
                merged.remove(existing)
        merged.append(unit)
    return [tuple(sorted(unit)) for unit in merged]


def select_requests(block, indices, *, prefix=""):
    indices = set(indices)
    labels = {r.label for i, r in enumerate(block.requests) if i in indices}
    if any(label not in labels for i, r in enumerate(block.requests) if i in indices for label, _ in r.dependencies):
        raise ValueError("fragment omits a required predecessor")
    req = tuple(replace(r, label=prefix+(r.label or f"r{i}"),
        dependencies=tuple((prefix+label, event) for label, event in r.dependencies))
        for i, r in enumerate(block.requests) if i in indices)
    mapping = {old: j for j, old in enumerate(sorted(indices))}
    metadata = {**block.metadata,
        "data_dependencies": [[mapping[i] for i in g] for g in block.metadata.get("data_dependencies", ()) if all(i in indices for i in g)],
        "request_groups": [[prefix+x for x in g] for g in block.metadata.get("request_groups", ()) if all(x in labels for x in g)],
        "request_relations": [{**x, "left": prefix+x["left"], "right": prefix+x["right"]}
            for x in block.metadata.get("request_relations", ()) if x["left"] in labels and x["right"] in labels]}
    if "reset_after_requests" in block.metadata:
        metadata["reset_after_requests"] = sorted({sum(i < p for i in indices)
            for p in block.metadata["reset_after_requests"]
            if any(i < p for i in indices) and any(i >= p for i in indices)})
    if "maintenance_actions" in block.metadata:
        metadata["maintenance_actions"] = [{**a,"after_request":prefix+a["after_request"]}
            for a in block.metadata["maintenance_actions"] if a["after_request"] in labels]
    return explicit_program(req, name=prefix+block.block_id, metadata=metadata)


def edit_request_units(block, edits, feature_limits, *, normalize_timing=False):
    """Expand labelled edits over existing dependency/group components.

    Timing is an offered schedule, never a prediction of controller service.
    Request payloads, dependencies and interface identities stay intact.
    """
    if not edits and not normalize_timing:raise ValueError("unit edits must be nonempty")
    indices={r.label:i for i,r in enumerate(block.requests)}
    units=request_units(block);requests=list(block.requests)
    fragments=sorted({0,len(requests),*[b["request_index"] for b in block.metadata.get("block_boundaries",[])]})
    cuts=sorted({*fragments,
        *block.metadata.get("reset_after_requests",[])})
    quantum=1 if feature_limits["platform"]=="ramulator2" else 4
    retiming=normalize_timing or any(edit.get("kind") in {"schedule","schedule_requests","dependency"} for edit in edits)
    list_schedule=normalize_timing or any(edit.get("kind") in {"schedule_requests","dependency"} for edit in edits)
    # Materialize the existing offered timeline once. Its source FIFO ordering
    # is preserved unless a declared unit retiming explicitly changes it.
    for start,stop in zip(fragments,fragments[1:]) if retiming else ():
        due={}
        for i in range(start,stop):
            r=requests[i];arrival=r.arrival_cycle if r.arrival_cycle is not None else due.get(r.source_id,0)
            due[r.source_id]=arrival+quantum+((r.gap or 0)+quantum-1)//quantum*quantum
            requests[i]=replace(r,arrival_cycle=arrival,gap=0)
    expanded=[]
    for edit in edits:
        anchors=edit.get("anchors",[])
        if not anchors or any(label not in indices for label in anchors):raise ValueError("unit edit needs existing anchor labels")
        units=request_units(replace(block,requests=tuple(requests)))
        chosen=sorted({i for unit in units if any(indices[label] in unit for label in anchors) for i in unit})
        if edit["kind"]=="schedule_requests":chosen=sorted({indices[label] for label in anchors})
        segments={next(j for j,(start,stop) in enumerate(zip(cuts,cuts[1:])) if start<=i<stop) for i in chosen}
        if len(segments)!=1:raise ValueError("unit edit crosses a drain or reset boundary")
        kind=edit["kind"]
        if kind=="dependency":
            if set(edit)!={"kind","anchors","predecessor","event"} or len(anchors)!=1:
                raise ValueError("dependency edit needs one target anchor, predecessor and event")
            if edit["predecessor"] not in indices or edit["event"] not in {"accepted","completed","remove"}:
                raise ValueError("dependency edit references an unknown predecessor or event")
            target=indices[anchors[0]];predecessor=indices[edit["predecessor"]]
            if predecessor==target:raise ValueError("cyclic request dependency: request depends on itself")
            if not any(start<=predecessor<stop and start<=target<stop for start,stop in zip(cuts,cuts[1:])):
                raise ValueError("dependency edit crosses a drain or reset boundary")
            old=dict(requests[target].dependencies).get(edit["predecessor"])
            weakening=old is not None and (edit["event"]=="remove" or old=="completed" and edit["event"]=="accepted")
            if weakening:
                # Protect data ordering across the dependency cut, including
                # indirect W->...->R paths through unrelated requests.
                ancestors={predecessor};descendants={target}
                changed=True
                while changed:
                    before=(len(ancestors),len(descendants))
                    ancestors.update(indices[label] for i in list(ancestors) for label,_ in requests[i].dependencies)
                    descendants.update(i for i,r in enumerate(requests) if any(indices[label] in descendants for label,_ in r.dependencies))
                    changed=before!=(len(ancestors),len(descendants))
                from .bridge import protected_request_addresses
                def footprint(i):
                    return protected_request_addresses(replace(block,requests=(requests[i],)),
                        feature_limits["platform"],beat_bytes=feature_limits.get("beat_bytes"))
                if any((requests[a].op=="WRITE" or requests[b].op=="WRITE") and footprint(a)&footprint(b)
                       for a in ancestors for b in descendants):
                    raise ValueError("dependency edit would weaken an ordered overlapping write/read path")
            deps=[(label,event) for label,event in requests[target].dependencies if label!=edit["predecessor"]]
            if edit["event"]!="remove":deps.append((edit["predecessor"],edit["event"]))
            requests[target]=replace(requests[target],dependencies=tuple(deps))
        elif kind in {"schedule","schedule_requests"}:
            if set(edit)!={"kind","anchors","start_ck","step_ck"}:raise ValueError("schedule edit requires start_ck and step_ck")
            start,step=edit["start_ck"],edit["step_ck"]
            if any(type(v) is not int or v<0 or v%quantum for v in (start,step)):raise ValueError("unit schedule needs nonnegative representable CK")
            # Preserve dependency topology, but interleave distinct components
            # with other traffic using the requested offered timeline.
            for position,i in enumerate(chosen):requests[i]=replace(requests[i],arrival_cycle=start+position*step)
        elif kind=="translate":
            if set(edit)!={"kind","anchors","bank_delta","row_delta","column_delta"}:raise ValueError("translate edit requires three coordinate deltas")
            shifts=tuple(edit[k] for k in ("bank_delta","row_delta","column_delta"))
            if any(type(v) is not int for v in shifts):raise ValueError("coordinate deltas must be integers")
            dimensions=(feature_limits["banks"],feature_limits["rows"],feature_limits.get("columns",128))
            translated=list(requests)
            for i in chosen:
                coordinate=decode(requests[i].address)
                translated[i]=replace(requests[i],address=encode(*((v+d)%n for v,d,n in zip(coordinate,shifts,dimensions))))
            if not relocation_preserves_data([requests[i] for i in chosen],[translated[i] for i in chosen],feature_limits):
                raise ValueError("unit translation changes burst byte overlaps or interface legality")
            requests=translated
        else:raise ValueError("unknown unit edit kind")
        expanded.append({**edit,"expanded_labels":[requests[i].label for i in chosen]})
    # Stable topological merge of the requested timelines. Reorder whole
    # requests, including payloads; never remove dependencies or clamp times.
    order=[]
    for start,stop in zip(cuts,cuts[1:]) if retiming else ():
        remaining=set(range(start,stop));done=set(order)
        source_release={};release={}
        while remaining:
            ready=[i for i in remaining if all(indices[label] in done for label,_ in requests[i].dependencies)]
            if not ready:raise ValueError("unit schedule has cyclic or cross-boundary dependencies")
            def release_at(j):
                r=requests[j]
                return max(r.arrival_cycle,source_release.get(r.source_id,0),
                    max((release.get(indices[label],requests[indices[label]].arrival_cycle or 0)
                         for label,_ in r.dependencies),default=0))
            i=min(ready,key=lambda j:(release_at(j) if list_schedule else requests[j].arrival_cycle,j))
            if list_schedule:
                # Earliest-release list scheduling: a lower-bound time is not
                # a deadline. Propagate dependency and source-order releases.
                r=requests[i]
                ready_at=release_at(i)
                requests[i]=replace(r,arrival_cycle=ready_at)
                release[i]=ready_at;source_release[r.source_id]=ready_at
            order.append(i);done.add(i);remaining.remove(i)
    if not retiming:order=list(range(len(requests)))
    remap={old:new for new,old in enumerate(order)}
    metadata={**block.metadata,"unit_edits":expanded,
        "data_dependencies":[sorted(remap[i] for i in group) for group in block.metadata.get("data_dependencies",[])]}
    result=explicit_program([requests[i] for i in order],name=block.block_id,metadata=metadata)
    # A dependency may force a request later in source order than another
    # request with an earlier minimum arrival. Reject that conflict explicitly.
    for start,stop in zip(cuts,cuts[1:]) if retiming else ():
        previous={}
        for r in result.requests[start:stop]:
            if r.arrival_cycle<previous.get(r.source_id,0):raise ValueError("unit schedule contradicts source FIFO/dependency order")
            previous[r.source_id]=r.arrival_cycle
    return result


def relocation_preserves_data(original, relocated, feature_limits):
    """Preserve every byte overlap and offset under the actual interface map."""
    from .request_features import source_width, validate_fault
    platform=feature_limits["platform"]
    def interval(r):
        bank,row,col=decode(r.address)
        if bank>=feature_limits["banks"] or row>=feature_limits["rows"] or col>=feature_limits.get("columns",128):
            raise ValueError("translated coordinate exceeds configured geometry")
        validate_fault(r,feature_limits)
        if platform=="opendram":
            from ..opendram_backend import _axi_address
            start=_axi_address(r.address)+r.byte_offset
        elif platform=="vivado_xsim_mig":
            from ..mig_backend import mig_address
            start=mig_address(bank,row,col)+r.byte_offset
        elif platform=="litedram":
            from ..litedram_backend import physical_address
            start=physical_address(r.address,rows=feature_limits["rows"],banks=feature_limits["banks"])+r.byte_offset
        else:return (r.address,r.address+1)
        size=source_width(feature_limits,r.source_id)*r.burst_length
        if start%4096+size>4096:raise ValueError("translated burst crosses AXI 4KB boundary")
        return start,start+size
    try:
        old=[interval(r) for r in original];new=[interval(r) for r in relocated]
    except ValueError:return False
    if len(old)!=len(new):return False
    for i,(a,b) in enumerate(zip(old,new)):
        if a[1]-a[0]!=b[1]-b[0]:return False
        for c,d in zip(old[:i],new[:i]):
            old_overlap=max(a[0],c[0])<min(a[1],c[1])
            new_overlap=max(b[0],d[0])<min(b[1],d[1])
            if old_overlap!=new_overlap or old_overlap and a[0]-c[0]!=b[0]-d[0]:return False
    return True


def bind_fragments(left, right, rng, feature_limits, resource_binding=None):
    """Share scheduling resources while keeping unrelated writes off live data.

    Whole-fragment bank bijections retain address/BG relations. Candidate
    mappings must also preserve byte overlaps under the active INCR mapping.
    """
    from .bridge import protected_request_addresses
    banks, rows = feature_limits["banks"], feature_limits["rows"]
    binding = resource_binding
    if binding is None and rng.random()<.5:
        binding={"left":rng.choice(left.requests).label,"right":rng.choice(right.requests).label,
                 "level":rng.choice(("bank","bg")),"equal":rng.choice((True,False))}
    mapped = list(right.requests)
    if binding is not None:
        if binding["level"] not in {"bank","bg"}:
            raise ValueError("fragment resource binding supports bank or bg")
        a=next(r for r in left.requests if r.label==binding["left"])
        b=next(r for r in right.requests if r.label==binding["right"])
        ab,bb=decode(a.address)[0],decode(b.address)[0]
        targets=[i for i in range(banks) if ((i==ab) if binding["level"]=="bank" else (i//4==ab//4))==binding["equal"]]
        candidates=[]
        for target in targets:
            bg_shift=(target//4-bb//4)%(banks//4);bank_shift=(target%4-bb%4)%4
            candidate=[replace(r,address=encode(((decode(r.address)[0]//4+bg_shift)%(banks//4))*4+
                (decode(r.address)[0]%4+bank_shift)%4,*decode(r.address)[1:])) for r in mapped]
            if relocation_preserves_data(right.requests,candidate,feature_limits):candidates.append(candidate)
        if not candidates:raise ValueError("resource binding has no mapping preserving burst byte overlaps")
        mapped=rng.choice(candidates)

    def footprint(reqs):
        addresses={};writes={}
        for r in reqs:
            single=replace(right,requests=(r,))
            for address in protected_request_addresses(single,feature_limits["platform"],beat_bytes=feature_limits.get("beat_bytes")):
                bank,row,col=decode(address);key=(bank,col)
                addresses.setdefault(key,set()).add(row)
                if r.op=="WRITE":writes.setdefault(key,set()).add(row)
        return addresses,writes
    la,lw=footprint(left.requests);ra,rw=footprint(mapped)
    forbidden=set()
    for first,second in ((lw,ra),(la,rw)):
        for key in first.keys() & second.keys():
            forbidden.update((a-b)%rows for a in first[key] for b in second[key])
    shift=0
    if 0 in forbidden:
        available=[i for i in range(1,rows) if i not in forbidden]
        rng.shuffle(available)
        for shift in available:
            translated=[replace(r,address=encode(decode(r.address)[0],(decode(r.address)[1]+shift)%rows,decode(r.address)[2])) for r in mapped]
            if relocation_preserves_data(mapped,translated,feature_limits):
                mapped=translated
                break
        else:raise ValueError("no row translation preserves fragment data without interference")
    right=explicit_program(mapped,name=right.block_id,metadata=right.metadata)
    relation=[] if binding is None else [binding]
    return right,{"resource_binding":binding,"right_row_shift":shift,
        "conflicting_row_shifts":len(forbidden)},relation


def combine_programs(left, right, seed, max_requests, *, feature_limits=None, resource_binding=None, align_interactions=False):
    rng = random.Random(seed)
    a, b = request_units(left), request_units(right)
    rng.shuffle(a); rng.shuffle(b)
    selected = [[], []]
    # Keep complete units from both parents, bounded before joining.
    first=[]
    for side,(pool,parent) in enumerate(((a,left),(b,right))):
        anchor=resource_binding["left" if side==0 else "right"] if resource_binding else None
        anchors=set(parent.metadata.get("fragment_anchor_labels",()))
        if anchor:anchors.add(anchor)
        anchored=[u for u in pool if any(parent.requests[i].label in anchors for i in u)]
        unit=tuple(sorted({i for u in anchored for i in u})) if anchored else pool[-1]
        for chosen in anchored or [unit]:pool.remove(chosen)
        first.append((side,unit))
    if sum(len(unit) for _,unit in first)>max_requests:
        raise ValueError("request budget cannot retain both observed interaction anchors")
    pending=first
    while pending or a or b:
        if pending:side,unit=pending.pop(0)
        else:
            side=rng.choice([i for i,pool in enumerate((a,b)) if pool])
            unit=(a,b)[side].pop()
        if sum(map(len, selected))+len(unit) <= max_requests:
            selected[side].extend(unit)
    if not all(selected):
        raise ValueError("request budget cannot hold complete units from both parents")
    parts = [select_requests(p, chosen, prefix=f"p{side}-") for side, (p, chosen) in enumerate(zip((left,right),selected))]
    binding={};cross_relations=[]
    if align_interactions and resource_binding is None and feature_limits is not None:
        anchors=[[r for r in p.requests if r.label in {f"p{side}-"+label for label in parent.metadata.get("fragment_anchor_labels",())}]
            for side,(p,parent) in enumerate(zip(parts,(left,right)))]
        if all(anchors):
            resource_binding={"left":rng.choice(anchors[0]).label.removeprefix("p0-"),
                "right":rng.choice(anchors[1]).label.removeprefix("p1-"),
                "level":rng.choice(("bank","bg")),"equal":rng.choice((True,False))}
    if feature_limits is not None:
        if resource_binding is not None:
            resource_binding={**resource_binding,"left":"p0-"+resource_binding["left"],"right":"p1-"+resource_binding["right"]}
        parts[1],binding,cross_relations=bind_fragments(*parts,rng,feature_limits,resource_binding)
    # Merge planned arrivals, rather than randomly placing an earlier absolute
    # arrival behind a later one in the same source FIFO. Parent order is kept.
    timed=align_interactions or any(r.arrival_cycle is not None for p in parts for r in p.requests)
    if timed:
        for side,p in enumerate(parts):
            due=Counter();req=[]
            for r in p.requests:
                arrival=r.arrival_cycle if r.arrival_cycle is not None else due[r.source_id]
                req.append(replace(r,arrival_cycle=arrival,gap=0))
                gap=r.gap or 0
                rtl=feature_limits and feature_limits["platform"] in {"opendram","vivado_xsim_mig"}
                due[r.source_id]=arrival+(4+((gap+3)//4)*4 if rtl else 1+gap)
            parts[side]=replace(p,requests=tuple(req))
    alignment=None
    if align_interactions:
        # Translate whole fragment timelines. Preserve their internal spacing
        # and dependencies while bringing the selected interactions together.
        anchors=[]
        for side,(p,parent) in enumerate(zip(parts,(left,right))):
            labels={f"p{side}-"+label for label in parent.metadata.get("fragment_anchor_labels",())}
            anchors.append(min((r.arrival_cycle for r in p.requests if r.label in labels),
                default=min(r.arrival_cycle for r in p.requests)))
        quantum=1 if not feature_limits or feature_limits["platform"]=="ramulator2" else 4
        delta=(anchors[0]-anchors[1])//quantum*quantum
        shifts=[0,delta]
        origin=min(r.arrival_cycle+shifts[side] for side,p in enumerate(parts) for r in p.requests)
        if origin<0:shifts=[s-origin for s in shifts]
        parts=[replace(p,requests=tuple(replace(r,arrival_cycle=r.arrival_cycle+shift) for r in p.requests))
            for p,shift in zip(parts,shifts)]
        alignment={"anchor_arrivals_before_ck":anchors,"fragment_shifts_ck":shifts,
            "anchor_arrivals_after_ck":[a+s for a,s in zip(anchors,shifts)]}
    # Interleave while retaining each parent's order and explicit dependencies.
    queues = [list(p.requests) for p in parts]
    req = []
    while any(queues):
        ready=[i for i,q in enumerate(queues) if q]
        if timed:
            earliest=min(queues[i][0].arrival_cycle for i in ready)
            ready=[i for i in ready if queues[i][0].arrival_cycle==earliest]
        side = rng.choice(ready)
        req.append(queues[side].pop(0))
    arrival_adjustments=[]
    if timed:
        last=Counter()
        for i,r in enumerate(req):
            if r.arrival_cycle<last[r.source_id]:
                arrival_adjustments.append({"request":r.label,"before":r.arrival_cycle,"after":last[r.source_id]})
                req[i]=replace(r,arrival_cycle=last[r.source_id])
            last[r.source_id]=req[i].arrival_cycle
    if feature_limits and feature_limits.get("axi"):
        # Preserve reuse within each parent's explicit ID namespace, but never
        # alias the other parent's outstanding transaction identities.
        from .request_features import transaction_id_modulus
        modulus = transaction_id_modulus(feature_limits)
        sequence=Counter();used={};mapping={}
        for r in req:
            if r.label.startswith("p0-"):
                used.setdefault(r.source_id,set()).add(sequence[r.source_id]%modulus if r.transaction_id is None else r.transaction_id)
            sequence[r.source_id]+=1
        for i,r in enumerate(req):
            if not r.label.startswith("p1-"):continue
            key=(r.source_id,r.transaction_id if r.transaction_id is not None else r.label)
            if key not in mapping:
                reserved=used.setdefault(r.source_id,set())
                value=next((j for j in range(modulus) if j not in reserved),None)
                if value is None:raise ValueError("fragment transaction ID domain exhausted")
                mapping[key]=value;reserved.add(value)
            req[i]=replace(r,transaction_id=mapping[key])
    return explicit_program(req, name="combined-program", metadata={
        "data_dependencies":[sorted(next(i for i,r in enumerate(req) if r.label==p.requests[j].label) for j in g)
            for p in parts for g in p.metadata.get("data_dependencies",())],
        "request_groups": [g for p in parts for g in p.metadata.get("request_groups", ())],
        "request_relations": [x for p in parts for x in p.metadata.get("request_relations", ())]+cross_relations,
        "fragment_binding":binding,
        "maintenance_actions": [a for p in parts for a in p.metadata.get("maintenance_actions",())],
        "reset_after_requests": sorted({next(i+1 for i,r in enumerate(req) if r.label==p.requests[position-1].label)
            for p in parts for position in p.metadata.get("reset_after_requests",())
            if next(i+1 for i,r in enumerate(req) if r.label==p.requests[position-1].label)<len(req)}),
        "arrival_adjustments":arrival_adjustments,
        "interaction_alignment":alignment,
        "fragment_origins":[{"parent":parent.block_id,"window_ck":parent.metadata.get("fragment_window_ck"),
            "anchor_labels":parent.metadata.get("fragment_anchor_labels",[]),
            "selected_labels":[parent.requests[i].label for i in sorted(chosen)]}
            for parent,chosen in zip((left,right),selected)],
        "parents": [left.block_id, right.block_id], "last_relation_mutation": "fragment_interleave"})


def observed_fragment(block, trace, seed, *, anchor_ids=None):
    """Select a real service window with dependency and overlapping traffic."""
    if trace is None:
        return block
    events=[e for e in trace.events if e.kind in {"RD","WR","RDA","WRA"} and
        type(e.payload.get("request_id")) is int and e.payload["request_id"]<len(block.requests)]
    if not events:
        return block
    anchors={i for i in anchor_ids or () if type(i) is int and 0<=i<len(block.requests)}
    rng=random.Random(seed)
    candidates=[i for i,e in enumerate(events) if e.payload["request_id"] in anchors]
    index=rng.choice(candidates) if candidates else rng.randrange(len(events))
    window=events[max(0,index-2):min(len(events),index+3)]
    if anchors:
        window=sorted({id(e):e for e in (*window,*(e for e in events if e.payload["request_id"] in anchors))}.values(),key=lambda e:e.cycle)
    start,end=window[0].cycle,window[-1].cycle
    chosen={e.payload["request_id"] for e in window}|anchors
    accepted={e.payload["request_id"]:e.cycle for e in trace.events if e.kind=="request"}
    completed={e.payload["request_id"]:e.cycle for e in trace.events if e.kind=="completed" or
        e.kind=="rtl_event" and e.payload.get("kind")=="write_interface_completed"}
    chosen.update(i for i,t in accepted.items() if i<len(block.requests) and t<=end and completed.get(i,end)>=start)
    for unit in request_units(block):
        if chosen & set(unit):chosen.update(unit)
    fragment=select_requests(block,chosen)
    return replace(fragment,metadata={**fragment.metadata,"fragment_window_ck":[start,end],
        "fragment_anchor_labels":[block.requests[i].label for i in sorted(anchors)],
        "fragment_request_labels":[block.requests[i].label for i in sorted(chosen)]})


def retime_request_program(block, rng, feature_limits, *, change_phase=False):
    """Interleave intact dependency chains and sample a whole traffic timeline."""
    units = [list(unit) for unit in request_units(block)]
    rng.shuffle(units)
    order = [unit[i] for i in range(max(map(len, units))) for unit in units if i < len(unit)]
    quantum = 1 if feature_limits["platform"] == "ramulator2" else 4
    period = max(quantum, feature_limits.get("refresh_period_ck", quantum))
    window = max(quantum, feature_limits.get("traffic_window_ck", 2*period))
    offset = (rng.randrange(max(1, min(period, window//2)//quantum))*quantum
              if change_phase else min((r.arrival_cycle or 0 for r in block.requests), default=0))
    max_units = max(1, min(2*period, max(quantum, window-offset))//quantum)
    level = rng.randrange(max_units.bit_length())
    span = rng.randint(1 << level, min(max_units, (1 << (level+1))-1))*quantum
    shape = rng.choice(("dense", "paced", "bursts"))
    batch = rng.randint(1, max(1, len(order)//2)) if shape == "bursts" else 1
    slots = (len(order)-1)//batch
    requests = []
    for i, old in enumerate(order):
        arrival = offset if shape == "dense" or not slots else offset+(i//batch)*span//slots//quantum*quantum
        requests.append(replace(block.requests[old], arrival_cycle=arrival, gap=0))
    mapping = {old:new for new,old in enumerate(order)}
    metadata = {**block.metadata, "temporal_shape": shape,
        "last_relation_mutation": "maintenance" if change_phase else "arrival",
        "data_dependencies": [[mapping[i] for i in group] for group in block.metadata.get("data_dependencies", ())]}
    return explicit_program(requests, name=block.block_id, metadata=metadata)


def mutate_request_program(block, seed, feature_limits, *, action=None, max_requests=256):
    from .request_features import sample_axi_timing, sample_fault_mask, sample_byte_offset
    rng = random.Random(seed)
    choices = ["rename", "resource", "arrival", "grow", "delete", "direction",
               "dependency", "relation"]
    if feature_limits["beat_bytes"]:
        choices.extend(("data","interface"))
    if feature_limits.get("refresh_period_ck"):
        choices.append("maintenance")
    action = action or rng.choice(choices)
    requests = list(block.requests)
    units = request_units(block)
    unit = rng.choice(units)
    metadata = dict(block.metadata)
    if action == "dependency":
        # Forward edges preserve a topological request order. Acceptance and
        # completion are distinct causal events, sampled without coverage IDs.
        if len(requests) < 2:
            raise ValueError("dependency editing requires two requests")
        edges = [(i, label, event) for i, r in enumerate(requests)
                 for label, event in r.dependencies]
        operation = rng.choice(("add", "remove", "event") if edges else ("add",))
        if operation == "add":
            pairs = [(i, j) for j in range(1, len(requests)) for i in range(j)
                     if requests[i].label not in dict(requests[j].dependencies)]
            if not pairs:
                raise ValueError("all forward dependency edges already present")
            i, j = rng.choice(pairs)
            label, event = requests[i].label, rng.choice(("accepted", "completed"))
            requests[j] = replace(requests[j], dependencies=requests[j].dependencies+((label,event),))
        else:
            j, label, event = rng.choice(edges)
            dependencies = tuple((key, ("accepted" if value == "completed" else "completed"))
                                 if key == label else (key,value)
                                 for key,value in requests[j].dependencies) if operation == "event" else tuple(
                                     (key,value) for key,value in requests[j].dependencies if key != label)
            # Existing non-forward programs may have additional source ordering;
            # WorkloadIR below still checks the resulting graph for cycles.
            requests[j] = replace(requests[j], dependencies=dependencies)
        metadata["dependency_edit"] = {"operation":operation, "left":label,
                                       "right":requests[j].label}
    elif action == "relation":
        # Edit one sparse constraint, then search whole-unit translations.
        # All other declared constraints must remain true; infeasible edits
        # are rejected instead of rewriting their truth values.
        others = [i for i in range(len(requests)) if i not in unit]
        if not others:
            raise ValueError("relation editing requires two independent units")
        multibeat = feature_limits.get("axi") and any(requests[i].burst_length>1 for i in unit)
        # A burst-preserving row translation cannot change bank/BG or column.
        # Sample from attainable edits instead of repeatedly proposing an
        # equality outside that transformation's domain.
        pairs=[]
        for left in others:
            a=decode(requests[left].address)
            for right in unit:
                b=decode(requests[right].address)
                for level in ("address","row","bank","bg"):
                    if level=="address" and requests[left].byte_offset!=requests[right].byte_offset:continue
                    if multibeat and (level in {"bank","bg"} or a[0]!=b[0] or
                                      level=="address" and a[2]!=b[2]):continue
                    pairs.append((left,right,level))
        if not pairs:
            raise ValueError("no burst-preserving resource relation edit")
        left,right,level=rng.choice(pairs)
        a, b = decode(requests[left].address), decode(requests[right].address)
        def projection(coordinate):
            return {"address":coordinate, "row":coordinate[:2],
                    "bank":coordinate[0], "bg":coordinate[0]//4}[level]
        relation = {"left":requests[left].label, "right":requests[right].label,
                    "level":level, "equal":projection(a) != projection(b)}
        rels = [r for r in metadata.get("request_relations", ())
                if not (r["level"] == level and
                        {r["left"],r["right"]} == {relation["left"],relation["right"]})]
        metadata["request_relations"] = rels+[relation]
        # Keep unconstrained coordinates unchanged for the first proposal.
        target = {"address":a, "row":(a[0],a[1],b[2]),
                  "bank":(a[0],b[1],b[2]),
                  "bg":(a[0]//4*4+b[0]%4,b[1],b[2])}[level]
        candidates = [target]+[(sample_coordinate(rng,feature_limits["banks"]),
            sample_coordinate(rng,feature_limits["rows"]),
            sample_coordinate(rng,feature_limits.get("columns",128))) for _ in range(64)]
        for target in candidates:
            if multibeat and (target[0] != b[0] or target[2] != b[2]):
                target = (b[0],target[1],b[2])
            trial = list(requests)
            for i in unit:
                bank,row,column = decode(requests[i].address)
                trial[i] = replace(requests[i],address=encode(
                    (bank+target[0]-b[0])%feature_limits["banks"],
                    (row+target[1]-b[1])%feature_limits["rows"],
                    (column+target[2]-b[2])%feature_limits.get("columns",128)))
            try:
                result = explicit_program(trial,name=block.block_id,metadata={**metadata,
                    "last_relation_mutation":action, "resource_relation_edit":relation})
            except ValueError:
                continue
            return result
        raise ValueError("resource relation edit has no feasible translation")
    elif action == "rename":
        # OpenDRAM INCR beats traverse bank bits. Keep their physical offset
        # relationships by translating rows only when any transaction is multibeat.
        bgs = list(range(feature_limits["banks"]//4)); rng.shuffle(bgs)
        banks = [rng.sample(range(4), 4) for _ in bgs]
        if feature_limits.get("axi") and any(r.burst_length>1 for r in requests):
            bgs=list(range(feature_limits["banks"]//4))
            banks=[list(range(4)) for _ in bgs]
        shift = rng.randrange(1, feature_limits["rows"])
        for i, r in enumerate(requests):
            b, row, c = decode(r.address)
            requests[i] = replace(r, address=encode(bgs[b//4]*4+banks[b//4][b%4],
                (row+shift) % feature_limits["rows"], c))
    elif action == "resource":
        b, row, _ = decode(requests[unit[0]].address)
        target_bank = sample_coordinate(rng, feature_limits["banks"])
        target_row = sample_coordinate(rng, feature_limits["rows"])
        for i in unit:
            oldb, oldr, c = decode(requests[i].address)
            requests[i] = replace(requests[i], address=encode((oldb+target_bank-b)%feature_limits["banks"],
                (oldr+target_row-row)%feature_limits["rows"], c))
        changed = {requests[i].label for i in unit}
        # Make the changed cross-unit constraints explicit, keeping their level.
        rels = []
        for rel in metadata.get("request_relations", ()):
            rel = dict(rel)
            if (rel["left"] in changed) != (rel["right"] in changed):
                labels = {r.label:r for r in requests}
                x,y = (decode(labels[rel[k]].address) for k in ("left","right"))
                values={"address":((x,labels[rel["left"]].byte_offset),(y,labels[rel["right"]].byte_offset)),
                    "bank":(x[0],y[0]),"row":(x[:2],y[:2]),"bg":(x[0]//4,y[0]//4)}[rel["level"]]
                rel["equal"] = values[0] == values[1]
            rels.append(rel)
        metadata["request_relations"] = rels
    elif action == "arrival":
        if rng.random()<.5:
            rng.shuffle(units)
            order=[i for u in units for i in u]
            requests=[replace(requests[i],arrival_cycle=None) for i in order]
            mapping={old:new for new,old in enumerate(order)}
            metadata["data_dependencies"]=[[mapping[i] for i in g] for g in metadata.get("data_dependencies",())]
        else:
            return retime_request_program(block, rng, feature_limits)
    elif action == "interface":
        from .request_features import source_width
        sources=list(range(feature_limits["sources"]));rng.shuffle(sources)
        if len(set(feature_limits.get("beat_bytes_by_source",())))<=1:
            requests=[replace(r,source_id=sources[r.source_id]) for r in requests]
        length=rng.choice(feature_limits["burst_lengths"])
        offset=sample_byte_offset(rng,feature_limits,requests[unit[0]].source_id)
        for i in unit:
            r=requests[i];b,row,c=decode(r.address)
            width=source_width(feature_limits,r.source_id)
            if offset%width:raise ValueError("shared offset violates source alignment")
            data=tuple(rng.getrandbits(width*8) for _ in range(length)) if r.op=="WRITE" else ()
            full=(1<<width)-1
            masks=r.beat_byte_enable or (full if r.byte_enable is None else r.byte_enable,)
            masks=tuple(masks[j%len(masks)] for j in range(length)) if data else ()
            requests[i]=replace(r,address=encode(b,row,c&~7 if length>1 else c),burst_length=length,
                byte_offset=offset,
                axi_timing=sample_axi_timing(rng,feature_limits),
                auto_precharge=bool(rng.randrange(2)) if feature_limits.get("auto_precharge") else r.auto_precharge,
                write_data=data[0] if data and length==1 else None,byte_enable=masks[0] if masks and length==1 else None,
                beat_data=data if length>1 else (),beat_byte_enable=masks if length>1 else ())
    elif action == "maintenance":
        if feature_limits.get("runtime_reset") and len(requests)>1 and rng.random()<.5:
            positions=list(metadata.get("reset_after_requests",()))
            if positions and rng.random()<.4: positions.pop(rng.randrange(len(positions)))
            else:
                position=rng.randrange(1,len(requests))
                if len(positions)>=feature_limits["max_runtime_resets"]: positions[rng.randrange(len(positions))]=position
                else: positions.append(position)
            metadata["reset_after_requests"]=sorted(set(positions))
            return explicit_program(requests,name=block.block_id,metadata=metadata)
        if feature_limits.get("maintenance_kinds") and rng.random()<.5:
            actions=list(metadata.get("maintenance_actions",()))
            new={"after_request":rng.choice(requests).label,"delay_ck":4*rng.randrange(65),
                 "kind":rng.choice(feature_limits["maintenance_kinds"])}
            if actions and rng.random()<.5: actions[rng.randrange(len(actions))]=new
            else: actions.append(new)
            metadata["maintenance_actions"]=actions
            return explicit_program(requests,name=block.block_id,metadata=metadata)
        return retime_request_program(block, rng, feature_limits, change_phase=True)
    elif action == "data":
        from .request_features import source_width
        writes=[i for i in unit if requests[i].op=="WRITE"]
        if not writes:
            raise ValueError("selected unit has no write payload")
        i=rng.choice(writes);r=requests[i]
        width=source_width(feature_limits,r.source_id)
        data=tuple(rng.getrandbits(width*8) for _ in range(r.burst_length))
        # Never remove an enabled byte from the initialization chain. Extra
        # enabled bytes and payload changes are checked by the same scoreboard.
        masks=r.beat_byte_enable or ((1<<width)-1 if r.byte_enable is None else r.byte_enable,)*r.burst_length
        masks=tuple(mask | rng.getrandbits(width) for mask in masks)
        requests[i]=replace(r,write_data=data[0] if r.burst_length==1 else None,
            fault_xor_mask=sample_fault_mask(rng,feature_limits) if feature_limits.get("fault_codeword_bits") else r.fault_xor_mask,
            byte_enable=masks[0] if r.burst_length==1 else None,
            beat_data=data if r.burst_length>1 else (),beat_byte_enable=masks if r.burst_length>1 else ())
    elif action == "grow":
        if len(requests) >= max_requests:
            raise ValueError("request budget exhausted")
        extra = random_program(rng, rng.randint(1, min(8,max_requests-len(requests))), feature_limits)
        return combine_programs(block, extra, seed, max_requests,feature_limits=feature_limits)
    elif action == "delete":
        if len(unit) == len(requests):
            raise ValueError("cannot delete the only complete dependency unit")
        return select_requests(block, set(range(len(requests)))-set(unit))
    elif action == "direction":
        from .request_features import direction
        standalone = [u[0] for u in units if len(u)==1]
        if not standalone:
            raise ValueError("all request directions participate in dependencies")
        i = rng.choice(standalone)
        requests[i] = direction(requests[i], "WRITE" if requests[i].op=="READ" else "READ")
    else:
        raise ValueError("unknown group mutation")
    metadata["last_relation_mutation"] = action
    return explicit_program(requests, name=block.block_id, metadata=metadata)


def mutate_program(block: SemanticBlock, seed: int, feature_limits=None) -> SemanticBlock:
    """Mutate semantic relations, read/write sequence, gaps or refresh phase."""
    program = relation_program(block)
    rng = random.Random(seed)
    requests = list(block.requests)
    from .request_features import dependency_groups
    groups = dependency_groups(block)
    grouped = {i: group for group in groups for i in group}
    components = list(program.components)
    ops = list(program.operation_pattern)
    gaps = list(program.request_gaps)
    actions = ["address", "relation", "gap", "maintenance"]
    if len(grouped) < len(requests):
        actions.append("operation")
    if feature_limits and feature_limits["beat_bytes"]:
        actions.append("request_features")
    action = rng.choice(actions)
    if action == "request_features":
        from .request_features import mutate
        changed = mutate(block, rng, feature_limits, preserve_dependencies=True)
        segments = _pair_segments(changed.requests)
        program = replace(program, components=tuple(dict.fromkeys(s[2] for s in segments)),
            segments=segments, seed=seed)
        return replace(_persist(changed, program, changed.requests),
            metadata={**changed.metadata, "last_relation_mutation": action})
    bank_count = (feature_limits or {}).get("banks", 16)
    if action == "address":
        index = rng.randrange(len(requests)); b, r, c = decode(requests[index].address)
        b = (b + rng.choice((1, 2, 4, 8))) % bank_count
        r = (r + rng.choice((1, 2, 7))) % 32768
        for target in grouped.get(index, (index,)):
            requests[target] = replace(requests[target], address=encode(b, r, c))
        # Re-decode into local relation segments; don't retain a stale parent label.
        components = list(dict.fromkeys(segment[2] for segment in _pair_segments(tuple(requests))))
    elif action == "relation":
        if len(requests) < 2:
            new = "concrete_random"
        else:
            i = rng.randrange(len(requests) - 1)
            bank, row, col = decode(requests[i].address)
            next_bank, next_row, next_col = decode(requests[i + 1].address)
            new = rng.choice(("same_bank_same_row", "same_bank_diff_row", "same_bg", "different_bg"))
            if new == "same_bank_same_row": next_bank, next_row = bank, row
            elif new == "same_bank_diff_row": next_bank, next_row = bank, (row + 1) % 32768
            elif new == "same_bg":
                group_banks = [candidate for candidate in range((bank // 4) * 4, min(bank_count, (bank // 4 + 1) * 4)) if candidate != bank]
                next_bank = rng.choice(group_banks) if group_banks else bank
            elif bank // 4 == next_bank // 4:
                next_group = (bank // 4 + 1) % max(1, (bank_count + 3) // 4)
                next_bank = min(bank_count - 1, next_group * 4 + next_bank % 4)
            for target in grouped.get(i + 1, (i + 1,)):
                requests[target] = replace(requests[target], address=encode(next_bank, next_row, next_col))
            components = list(dict.fromkeys(segment[2] for segment in _pair_segments(tuple(requests))))
    elif action == "operation":
        choices = [i for i in range(len(ops)) if i not in grouped]
        i = rng.choice(choices); ops[i] = "WRITE" if ops[i] == "READ" else "READ"
        from .request_features import direction
        requests[i] = direction(requests[i], ops[i])
    elif action == "gap":
        protected = {i for group in groups for i in group[:-1]}
        i = rng.choice([i for i in range(len(gaps)) if i not in protected]); gaps[i] = rng.choice((0, 1, 4, 16, 64, 256, 1024))
        requests[i] = replace(requests[i], gap=gaps[i])
    else:
        phase = rng.choice(("none", "early", "middle", "late", "periodic"))
        if phase == "periodic":
            for i in range(0, len(gaps), max(1, len(gaps) // 4)):
                gaps[i] = max(gaps[i], 1024)
                requests[i] = replace(requests[i], gap=gaps[i])
        elif phase != "none":
            i = {"early": 0, "middle": len(gaps)//2, "late": len(gaps)-1}[phase]
            gaps[i] = max(gaps[i], 1024); requests[i] = replace(requests[i], gap=gaps[i])
        program = replace(program, maintenance_phase=phase)
    segments = _pair_segments(tuple(requests))
    if segments:
        # A pairwise relation genotype must describe every adjacent pair.  A
        # local mutation can invalidate a bank-sweep stride or other segment;
        # re-decode the phenotype instead of retaining stale constraints.
        components = list(dict.fromkeys(segment[2] for segment in segments))
    program = replace(program, components=tuple(dict.fromkeys(components)), operation_pattern=tuple(ops),
                      request_gaps=tuple(gaps), seed=seed, segments=segments)
    # Label each mutation in metadata for later operator accounting.
    result = _persist(replace(block, metadata={**block.metadata,
        "data_dependencies": [list(g) for g in groups]}), program, tuple(requests))
    return replace(result, metadata={**result.metadata, "last_relation_mutation": action})


def crossover_program(left: SemanticBlock, right: SemanticBlock, seed: int) -> SemanticBlock:
    """Block-level semantic crossover followed by concrete relation re-decode."""
    a, b = relation_program(left), relation_program(right)
    rng = random.Random(seed)
    n = min(len(left.requests), len(right.requests))
    if n < 2:
        raise ValueError("relation crossover requires at least two requests")
    from .request_features import dependency_groups
    left_groups, right_groups = dependency_groups(left), dependency_groups(right)
    cuts = [i for i in range(1, n) if not any(g[0] < i <= g[-1] for g in (*left_groups, *right_groups))]
    if not cuts:
        # Complete dependency groups are the smallest crossover units.
        cuts = [i for i in range(1, len(left.requests)+1) if not any(g[0] < i <= g[-1] for g in left_groups)]
        left_cut = rng.choice(cuts)
        right_cuts = [i for i in range(len(right.requests)) if not any(g[0] < i <= g[-1] for g in right_groups)
                      and left_cut + len(right.requests)-i <= max(len(left.requests),len(right.requests))]
        if not right_cuts:
            return replace(left, metadata={**left.metadata, "parents": [left.block_id, right.block_id]})
        right_cut = rng.choice(right_cuts)
    else:
        left_cut = right_cut = rng.choice(cuts)
    requests = tuple(left.requests[:left_cut]) + tuple(right.requests[right_cut:])
    ops = tuple(r.op for r in requests)
    gaps = tuple(r.gap or 0 for r in requests)
    segments = _pair_segments(requests)
    components = tuple(dict.fromkeys(segment[2] for segment in segments))
    phases = (a.maintenance_phase, b.maintenance_phase)
    phase = phases[rng.randrange(2)]
    program = RelationProgram(components, ops, gaps, phase, seed, rng.choice((1, 2, 3, 4)), tuple(segments))
    # Crossover can break a parent's exact simple predicate. Preserve both
    # semantic parents explicitly and validate concrete addresses, rather than
    # falsely relabeling the child as one parent template.
    child = replace(left, block_id=f"{left.block_id}x{right.block_id}", requests=requests)
    params = {"seed": seed, "stride": program.stride, "components": list(components),
              "operation_pattern": list(ops), "request_gaps": list(gaps), "maintenance_phase": phase,
              "composite_crossover": True, "segments": [list(segment) for segment in segments]}
    coords = [decode(request.address) for request in requests]
    rel = replace(child.address_relation, relation="composite",
                  banks=tuple(sorted({coord[0] for coord in coords})),
                  rows=tuple(sorted({coord[1] for coord in coords})),
                  columns=tuple(sorted({coord[2] for coord in coords})), parameters=params)
    groups = [list(g) for g in left_groups if g[-1] < left_cut]
    groups += [[i-right_cut+left_cut for i in g] for g in right_groups if g[0] >= right_cut]
    child = replace(child, address_relation=rel, metadata={**child.metadata,
        "data_dependencies": groups, "parents": [left.block_id, right.block_id]})
    validate_block(child, allow_composite=True)
    return child


def generate(relation: str, count: int, seed: int, *, banks=tuple(range(16)), rows=tuple(range(8)),
             columns=tuple(range(16)), stride=1, gap=0, window=4, block_id="relation") -> SemanticBlock:
    if relation not in RELATIONS or count < 1 or stride < 1 or window < 2:
        raise ValueError("invalid relation/count/stride/window")
    if not banks or not rows or not columns:
        raise ValueError("empty coordinate domain")
    if any(not 0 <= b < 16 for b in banks) or any(not 0 <= r < 32768 for r in rows):
        raise ValueError("relation geometry outside frozen mapper")
    for col in columns:
        physical_column(col)
    rng = random.Random(seed)
    bank, row = rng.choice(banks), rng.choice(rows)
    if relation in {"same_bank_diff_row", "hit_conflict_hit", "bank_row_cross", "row_column_sweep"} and len(set(rows)) < 2:
        raise ValueError("relation needs distinct rows")
    if relation in {"bank_sweep", "bank_row_cross"} and len(set(banks)) < 2:
        raise ValueError("relation needs distinct banks")
    group = [b for b in banks if b // 4 == bank // 4]
    other = [b for b in banks if b // 4 != bank // 4]
    if relation == "same_bg" and len(group) < 2 or relation == "different_bg" and not other:
        raise ValueError("relation bank-group domain is insufficient")
    if relation == "same_row_different_column" and len(columns) < 2:
        raise ValueError("relation needs distinct columns")
    if relation == "same_bank_diff_row" and stride % len(rows) == 0:
        raise ValueError("stride collapses different-row relation")
    if relation == "same_bg" and stride % len(group) == 0:
        raise ValueError("stride collapses same-BG bank switching")
    requests = []
    for i in range(count):
        b, r, c = bank, row, columns[(i * stride) % len(columns)]
        if relation == "concrete_random":
            b, r, c = rng.choice(banks), rng.choice(rows), rng.choice(columns)
        elif relation == "hot_row_reuse":
            r = row if i % 4 != 3 else rows[(rows.index(row) + 1) % len(rows)]
        elif relation == "same_bank_diff_row":
            r = rows[(i * stride) % len(rows)]
        elif relation == "hit_conflict_hit":
            r = rows[(i // 2) % 2]
        elif relation == "bank_sweep":
            b = banks[(i * stride) % len(banks)]
        elif relation == "same_bg":
            b = group[(i * stride) % len(group)]
        elif relation == "different_bg":
            b = bank if i % 2 == 0 else other[(i // 2 * stride) % len(other)]
        elif relation == "bank_row_cross":
            b, r = banks[(i * stride) % len(banks)], rows[(i // len(banks)) % len(rows)]
        elif relation == "row_column_sweep":
            r, c = rows[(i // len(columns)) % len(rows)], columns[(i * stride) % len(columns)]
        elif relation == "mixed":
            mode = (i // 4) % 4
            b = bank if mode < 2 else banks[(i * stride) % len(banks)]
            r = row if mode == 0 else rows[(i * stride) % len(rows)]
        requests.append(RequestSpec("READ" if i % 2 == 0 else "WRITE", encode(b, r, c), gap=gap,
                                    label=f"{block_id}:{i}"))
    params = {"seed": seed, "stride": stride}
    if relation == "refresh_bracket":
        # This labels a long-gap stimulus, never a claimed autonomous REF event.
        requests[max(0, count // 2 - 1)] = replace(requests[max(0, count // 2 - 1)], gap=10000)
    block = SemanticBlock(block_id, "relation_program", tuple(requests),
                          AddressRelation(relation, tuple(banks), tuple(rows), tuple(columns), window, params),
                          TimingPolicy(), metadata={"generator": "seeded_relation_v1"})
    validate_block(block)
    return block


def histogram(block: SemanticBlock) -> dict:
    coords = [decode(r.address) for r in block.requests]
    counts = Counter()
    for right in range(len(coords)):
        for left in range(max(0, right - block.address_relation.window + 1), right):
            a, b = coords[left], coords[right]
            key = ("same_bank_same_row" if a[:2] == b[:2] else
                   "same_bank_diff_row" if a[0] == b[0] else
                   "same_bg" if a[0] // 4 == b[0] // 4 else "different_bg")
            counts[key] += 1
            counts["different_column"] += a[2] != b[2]
    return {"window": block.address_relation.window, "pairs": sum(min(i, block.address_relation.window - 1) for i in range(len(coords))),
            "relations": dict(sorted(counts.items())), "unique_banks": len({c[0] for c in coords}),
            "unique_rows": len({c[:2] for c in coords}), "unique_columns": len({c[2] for c in coords})}


def validate_block(block: SemanticBlock, allow_composite: bool = False) -> None:
    if block.kind == "request_program":
        validate_request_program(block)
    rel = block.address_relation
    parameter_keys = {"seed", "stride", "components", "operation_pattern", "request_gaps", "maintenance_phase", "composite_crossover", "segments"}
    if set(rel.parameters) - parameter_keys:
        raise ValueError("unsupported relation parameters")
    if rel.relation == "composite" and allow_composite:
        components = tuple(rel.parameters.get("components", ()))
        if not components or any(name not in RELATIONS for name in components):
            raise ValueError("invalid composite relation components")
        if tuple(r.op for r in block.requests) != tuple(rel.parameters.get("operation_pattern", ())):
            raise ValueError("composite read/write genotype differs from concrete request stream")
        if tuple(r.gap or 0 for r in block.requests) != tuple(rel.parameters.get("request_gaps", ())):
            raise ValueError("composite gap genotype differs from concrete request stream")
        if rel.parameters.get("maintenance_phase", "none") not in {"none", "early", "middle", "late", "periodic"}:
            raise ValueError("invalid composite maintenance phase")
        coords = [decode(r.address) for r in block.requests]
        for bank, row, col in coords:
            physical_column(col)
            if rel.banks and bank not in rel.banks or rel.rows and row not in rel.rows or rel.columns and col not in rel.columns:
                raise ValueError("composite request lies outside declared geometry")
        segments = tuple((int(item[0]), int(item[1]), str(item[2]), int(item[3]))
                         for item in rel.parameters.get("segments", ()))
        if not segments:
            raise ValueError("composite genotype lacks inherited relation segments")
        if len(segments) != max(1, len(block.requests) - 1):
            raise ValueError("composite relation segments must describe every adjacent request pair")
        if set(segment[2] for segment in segments) != set(components):
            raise ValueError("composite component labels differ from pair segments")
        for index, (start, stop, relation, stride) in enumerate(segments):
            if start != index or stop != min(index + 2, len(block.requests)) or stride != 1:
                raise ValueError("invalid composite relation segment boundary")
            if stop - start == 2:
                left, right = coords[start], coords[start + 1]
                actual = ("same_bank_same_row" if left[:2] == right[:2] else
                          "same_bank_diff_row" if left[0] == right[0] else
                          "same_bg" if left[0] // 4 == right[0] // 4 else "different_bg")
                if relation != actual:
                    raise ValueError("composite relation segment disagrees with decoded addresses")
            elif relation != "concrete_random":
                raise ValueError("single-request composite must be concrete_random")
        return
    if rel.relation not in {*RELATIONS, "concrete", "different_bank"} and not (allow_composite and rel.relation == "composite"):
        raise ValueError(f"unknown address relation: {rel.relation}")
    coords = [decode(r.address) for r in block.requests]
    for b, r, c in coords:
        physical_column(c)
        if (rel.banks and b not in rel.banks) or (rel.rows and r not in rel.rows) or (rel.columns and c not in rel.columns):
            raise ValueError("re-decoded request lies outside relation domain")
    banks, rows = {c[0] for c in coords}, {c[1] for c in coords}
    if rel.relation in {"same_bank_same_row", "same_row_different_column", "read_write_turnaround", "refresh_bracket"} and (len(banks) != 1 or len(rows) != 1):
        raise ValueError("same-row relation violated")
    if rel.relation == "same_row_different_column" and len(coords) > 1 and any(a[2] == b[2] for a, b in zip(coords, coords[1:])):
        raise ValueError("different-column relation violated")
    if rel.relation == "same_bank_diff_row" and (len(banks) != 1 or len(coords) > 1 and len(rows) < 2):
        raise ValueError("row-conflict relation violated")
    if rel.relation == "hit_conflict_hit" and (len(banks) != 1 or any(c[1] != coords[i // 2 * 2][1] for i, c in enumerate(coords))
            or len(coords) >= 4 and coords[0][1] == coords[2][1]):
        raise ValueError("hit-conflict-hit input shape violated")
    if rel.relation == "same_bg" and len({b // 4 for b in banks}) != 1:
        raise ValueError("same-BG relation violated")
    if rel.relation == "same_bg" and len(coords) > 1 and any(a[0] == b[0] for a, b in zip(coords, coords[1:])):
        raise ValueError("same-BG requires distinct successive banks")
    if rel.relation == "different_bg" and len(coords) > 1 and any(a[0] // 4 == b[0] // 4 for a, b in zip(coords, coords[1:])):
        raise ValueError("different-BG relation violated")
    if rel.relation == "different_bank" and len(banks) < 2:
        raise ValueError("different-bank relation violated")
    stride = rel.parameters.get("stride", 1)
    if not isinstance(stride, int) or stride < 1:
        raise ValueError("invalid relation stride")
    if rel.relation == "hot_row_reuse":
        hot = coords[0][1]
        if len(banks) != 1 or any(c[1] != hot for i, c in enumerate(coords) if i % 4 != 3) or len(coords) >= 4 and coords[3][1] == hot:
            raise ValueError("hot-row reuse violated")
    if rel.relation == "mixed":
        if not rel.banks or not rel.rows:
            raise ValueError("mixed program requires explicit domains")
        fixed_bank, fixed_row = coords[0][:2]
        for i, (bank, row, _) in enumerate(coords):
            mode = (i // 4) % 4
            expected_bank = fixed_bank if mode < 2 else rel.banks[(i * stride) % len(rel.banks)]
            expected_row = fixed_row if mode == 0 else rel.rows[(i * stride) % len(rel.rows)]
            if (bank, row) != (expected_bank, expected_row):
                raise ValueError("mixed relation program violated")
    if rel.relation == "composite":
        if not allow_composite:
            raise ValueError("composite relation requires explicit validator opt-in")
        params = rel.parameters
        segments = tuple(tuple(item) for item in params.get("segments", ()))
        if segments:
            expected = _pair_segments(tuple(block.requests))
            if segments != expected:
                raise ValueError("composite relation segments differ from concrete request relationships")
            components = tuple(dict.fromkeys(item[2] for item in expected))
            if tuple(params.get("components", ())) != components:
                raise ValueError("composite relation components differ from decoded segments")
            if tuple(params.get("operation_pattern", ())) != tuple(r.op for r in block.requests):
                raise ValueError("composite operation genotype differs from concrete requests")
            if tuple(params.get("request_gaps", ())) != tuple(r.gap or 0 for r in block.requests):
                raise ValueError("composite timing genotype differs from concrete request gaps")
        return
    if "operation_pattern" in rel.parameters and tuple(r.op for r in block.requests) != tuple(rel.parameters["operation_pattern"]):
        raise ValueError("persistent read/write genotype differs from concrete requests")
    if "request_gaps" in rel.parameters and tuple(r.gap or 0 for r in block.requests) != tuple(rel.parameters["request_gaps"]):
        raise ValueError("persistent timing genotype differs from concrete request gaps")
    phase = rel.parameters.get("maintenance_phase", "none")
    if phase not in {"none", "early", "middle", "late", "periodic"}:
        raise ValueError("invalid maintenance phase")
    if phase in {"early", "middle", "late", "periodic"} and not any((r.gap or 0) >= 1000 for r in block.requests):
        raise ValueError("maintenance phase metadata has no corresponding real wait")
    if rel.relation in {"bank_sweep", "bank_row_cross", "row_column_sweep"}:
        if not rel.banks or not rel.rows or not rel.columns:
            raise ValueError("sweep requires explicit domains")
        for i, c in enumerate(coords):
            if rel.relation in {"bank_sweep", "bank_row_cross"} and c[0] != rel.banks[(i * stride) % len(rel.banks)]:
                raise ValueError("bank sweep stride violated")
            if rel.relation == "bank_sweep" and c[1] != coords[0][1]:
                raise ValueError("bank sweep row changed")
            if rel.relation == "bank_row_cross" and c[1] != rel.rows[(i // len(rel.banks)) % len(rel.rows)]:
                raise ValueError("bank-row cross violated")
            if rel.relation == "row_column_sweep" and (c[0] != coords[0][0] or c[1] != rel.rows[(i // len(rel.columns)) % len(rel.rows)]
                    or c[2] != rel.columns[(i * stride) % len(rel.columns)]):
                raise ValueError("row-column sweep violated")
    if rel.relation == "read_write_turnaround" and any(a.op == b.op for a, b in zip(block.requests, block.requests[1:])):
        raise ValueError("turnaround operation order violated")
    if rel.relation == "refresh_bracket" and len(block.requests) > 1 and not any((r.gap or 0) >= 10000 for r in block.requests[:-1]):
        raise ValueError("refresh-bracket stimulus lacks long inter-request wait")


def mutate(block: SemanticBlock, seed: int) -> SemanticBlock:
    if block.address_relation.relation == "composite":
        return mutate_program(block, seed)
    rel = block.address_relation
    generated = generate(rel.relation, len(block.requests), seed, banks=rel.banks or tuple(range(16)),
                         rows=rel.rows or tuple(range(8)), columns=rel.columns or tuple(range(16)),
                         stride=rel.parameters.get("stride", 1), window=rel.window, block_id=block.block_id)
    result = replace(block, requests=tuple(replace(old, address=new.address) for old, new in zip(block.requests, generated.requests)),
                     address_relation=generated.address_relation)
    return result
