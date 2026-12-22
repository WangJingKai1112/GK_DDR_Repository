"""Typed, backend-neutral workload intermediate representation."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .contracts import BackendCapability, Precondition


VALID_OPS = frozenset({"READ", "WRITE"})
AXI_TIMING_FIELDS = ("aw_delay_ck", "w_delay_ck", "r_stall_ck", "b_stall_ck")


@dataclass(frozen=True)
class AddressRelation:
    relation: str = "concrete"
    banks: tuple[int, ...] = ()
    rows: tuple[int, ...] = ()
    columns: tuple[int, ...] = ()
    window: int = 2
    parameters: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.window < 1:
            raise ValueError("address relation window must be positive")
        if any(value < 0 for value in (*self.banks, *self.rows, *self.columns)):
            raise ValueError("address relation coordinates must be non-negative")

    def as_dict(self) -> dict[str, Any]:
        return {
            "relation": self.relation,
            "banks": list(self.banks),
            "rows": list(self.rows),
            "columns": list(self.columns),
            "window": self.window,
            "parameters": dict(self.parameters),
        }


@dataclass(frozen=True)
class TimingPolicy:
    inter_request_gap: int = 0
    tail_gap: int = 0

    def __post_init__(self) -> None:
        if self.inter_request_gap < 0 or self.tail_gap < 0:
            raise ValueError("timing gaps must be non-negative")

    def as_dict(self) -> dict[str, int]:
        return {
            "inter_request_gap": self.inter_request_gap,
            "tail_gap": self.tail_gap,
        }


@dataclass(frozen=True)
class RequestSpec:
    op: str
    address: int | None = None
    gap: int | None = None
    label: str = ""
    source_id: int = 0
    arrival_cycle: int | None = None
    transaction_id: int | None = None
    write_data: int | None = None
    byte_enable: int | None = None
    burst_length: int = 1
    beat_data: tuple[int, ...] = ()
    beat_byte_enable: tuple[int, ...] = ()

    dependencies: tuple[tuple[str, str], ...] = ()
    auto_precharge: bool = False
    axi_timing: Mapping[str, int] = field(default_factory=dict)
    fault_xor_mask: int = 0
    byte_offset: int = 0

    def __post_init__(self) -> None:
        if type(self.byte_offset) is not int or self.byte_offset < 0:
            raise ValueError("byte_offset must be a nonnegative integer")
        if type(self.fault_xor_mask) is not int or not 0 <= self.fault_xor_mask < 1 << 512 or self.fault_xor_mask and self.op != "WRITE":
            raise ValueError("fault_xor_mask must be a nonnegative WRITE fault mask of at most 512 bits")
        if type(self.auto_precharge) is not bool:
            raise ValueError("auto_precharge must be boolean")
        if (not isinstance(self.axi_timing, dict) or set(self.axi_timing)-set(AXI_TIMING_FIELDS) or
                any(type(v) is not int or v<0 or v%4 for v in self.axi_timing.values())):
            raise ValueError("axi_timing uses AW/W delay and R/B stall CK values, nonnegative multiples of 4")
        object.__setattr__(self, "beat_data", tuple(self.beat_data))
        object.__setattr__(self, "beat_byte_enable", tuple(self.beat_byte_enable))
        object.__setattr__(self, "dependencies", tuple(tuple(x) for x in self.dependencies))
        if any(len(x) != 2 or not x[0] or x[1] not in {"accepted", "completed"} for x in self.dependencies):
            raise ValueError("dependencies require (request label, accepted/completed event)")
        if not 1 <= self.burst_length <= 64:
            raise ValueError("burst_length must be 1..64 interface beats")
        for name, values, width in (("beat_data", self.beat_data, 512), ("beat_byte_enable", self.beat_byte_enable, 64)):
            if values and (self.op != "WRITE" or len(values) != self.burst_length or any(not 0 <= x < 1 << width for x in values)):
                raise ValueError(name + " must contain one WRITE value per burst beat")
        if (self.beat_data and self.write_data is not None) or (self.beat_byte_enable and self.byte_enable is not None):
            raise ValueError("use either scalar or per-beat payload fields, not both")
        if self.op not in VALID_OPS:
            raise ValueError(f"unsupported request operation: {self.op}")
        if self.address is not None and self.address < 0:
            raise ValueError("request address must be non-negative")
        if self.gap is not None and self.gap < 0:
            raise ValueError("request gap must be non-negative")
        if self.source_id < 0 or (self.arrival_cycle is not None and self.arrival_cycle < 0) or (self.transaction_id is not None and self.transaction_id < 0):
            raise ValueError("source/arrival/transaction identity must be non-negative")
        if self.write_data is not None and (self.op != "WRITE" or not 0 <= self.write_data < 1 << 512):
            raise ValueError("write_data must be a WRITE 512-bit AXI beat")
        if self.byte_enable is not None and (self.op != "WRITE" or not 0 <= self.byte_enable < 1 << 64):
            raise ValueError("byte_enable must be a WRITE 64-bit AXI strobe")

    def as_dict(self) -> dict[str, Any]:
        return _request_dict(self)


@dataclass(frozen=True)
class SemanticBlock:
    block_id: str
    kind: str
    requests: tuple[RequestSpec, ...]
    address_relation: AddressRelation = field(default_factory=AddressRelation)
    timing: TimingPolicy = field(default_factory=TimingPolicy)
    precondition: Precondition = field(default_factory=Precondition)
    postcondition: Mapping[str, Any] = field(default_factory=dict)
    required_capabilities: frozenset[str] = frozenset({"request_stream"})
    intended_families: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.block_id:
            raise ValueError("block_id must not be empty")
        if not self.kind:
            raise ValueError("block kind must not be empty")
        if not self.requests:
            raise ValueError(f"block {self.block_id} must contain at least one request")

    def as_dict(self) -> dict[str, Any]:
        return {
            "block_id": self.block_id,
            "kind": self.kind,
            "requests": [request.as_dict() for request in self.requests],
            "address_relation": self.address_relation.as_dict(),
            "timing": self.timing.as_dict(),
            "precondition": self.precondition.as_dict(),
            "postcondition": dict(self.postcondition),
            "required_capabilities": sorted(self.required_capabilities),
            "intended_families": list(self.intended_families),
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class Request:
    op: str
    address: int
    gap: int
    block_id: str
    label: str = ""
    source_id: int = 0
    arrival_cycle: int | None = None
    transaction_id: int | None = None
    write_data: int | None = None
    byte_enable: int | None = None
    burst_length: int = 1
    beat_data: tuple[int, ...] = ()
    beat_byte_enable: tuple[int, ...] = ()
    dependencies: tuple[tuple[str, str], ...] = ()
    auto_precharge: bool = False
    axi_timing: Mapping[str, int] = field(default_factory=dict)
    fault_xor_mask: int = 0
    byte_offset: int = 0

    def as_dict(self) -> dict[str, Any]:
        return _request_dict(self)


def _request_dict(request):
    # Preserve historical request JSON/digests when extended AXI fields are unused.
    result = asdict(request)
    if not result.get("dependencies"):
        result.pop("dependencies", None)
    if not result.get("auto_precharge"):
        result.pop("auto_precharge", None)
    if not result.get("axi_timing"):
        result.pop("axi_timing", None)
    if not result.get("fault_xor_mask"):
        result.pop("fault_xor_mask", None)
    if not result.get("byte_offset"):
        result.pop("byte_offset", None)
    for name, default in (("source_id", 0), ("arrival_cycle", None), ("transaction_id", None), ("write_data", None), ("byte_enable", None), ("burst_length", 1), ("beat_data", ()), ("beat_byte_enable", ())):
        if result[name] == default:
            del result[name]
    return result


@dataclass(frozen=True)
class CompiledWorkload:
    name: str
    backend_id: str
    requests: tuple[Request, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "backend_id": self.backend_id,
            "requests": [request.as_dict() for request in self.requests],
        }

    def digest(self) -> str:
        import hashlib

        payload = json.dumps(self.as_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class WorkloadIR:
    name: str
    blocks: tuple[SemanticBlock, ...]
    schema_version: str = "stage1"
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("workload name must not be empty")
        if not self.blocks:
            raise ValueError("workload must contain at least one semantic block")
        requests = [r for b in self.blocks for r in b.requests]
        if any(r.dependencies for r in requests) or any(b.kind=="request_program" for b in self.blocks):
            labels = [r.label for r in requests]
            if not all(labels) or len(set(labels)) != len(labels):
                raise ValueError("request programs require unique nonempty request labels")
            edges = {r.label: {label for label, _ in r.dependencies} for r in requests}
            visiting, visited = set(), set()
            def visit(label):
                if label not in edges:
                    raise ValueError("unknown dependency request: " + label)
                if label in visiting:
                    raise ValueError("cyclic request dependencies")
                if label in visited:
                    return
                visiting.add(label)
                for parent in edges[label]:
                    visit(parent)
                visiting.remove(label)
                visited.add(label)
            for label in labels:
                visit(label)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "name": self.name,
            "blocks": [block.as_dict() for block in self.blocks],
            "metadata": dict(self.metadata),
        }

    def digest(self) -> str:
        import hashlib

        payload = json.dumps(self.as_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def compile(self, capability: BackendCapability) -> "CompilationResult":
        requests: list[Request] = []
        unsupported: set[str] = set()
        for block in self.blocks:
            missing = capability.missing(block.required_capabilities)
            if missing:
                unsupported.update(f"{block.block_id}:{item}" for item in sorted(missing))
                continue
            for index, template in enumerate(block.requests):
                if template.byte_offset and "request_byte_offsets" not in capability.supported:
                    unsupported.add(f"{block.block_id}:request_byte_offsets")
                    continue
                if template.fault_xor_mask and "ecc_fault_injection" not in capability.supported:
                    unsupported.add(f"{block.block_id}:ecc_fault_injection")
                    continue
                if template.auto_precharge and "transaction_auto_precharge" not in capability.supported:
                    unsupported.add(f"{block.block_id}:transaction_auto_precharge")
                    continue
                if template.axi_timing and "axi_timing_controls" not in capability.supported:
                    unsupported.add(f"{block.block_id}:axi_timing_controls")
                    continue
                if (template.burst_length != 1 or template.beat_data or template.beat_byte_enable) and "axi_bursts" not in capability.supported:
                    unsupported.add(f"{block.block_id}:axi_bursts")
                    continue
                if (template.source_id or template.transaction_id is not None) and "axi_transactions" not in capability.supported:
                    unsupported.add(f"{block.block_id}:axi_transactions")
                    continue
                if (template.write_data is not None or template.byte_enable is not None) and "write_payload" not in capability.supported:
                    unsupported.add(f"{block.block_id}:write_payload")
                    continue
                if template.address is None:
                    return CompilationResult(
                        status="invalid",
                        backend_id=capability.backend_id,
                        reason=f"block {block.block_id} request {index} has no concrete address",
                    )
                gap = block.timing.inter_request_gap if template.gap is None else template.gap
                if index == len(block.requests) - 1 and block.timing.tail_gap:
                    gap = block.timing.tail_gap
                requests.append(Request(template.op, template.address, gap, block.block_id, template.label,
                                        template.source_id, template.arrival_cycle, template.transaction_id, template.write_data, template.byte_enable,
                                        template.burst_length, template.beat_data, template.beat_byte_enable, template.dependencies, template.auto_precharge, template.axi_timing, template.fault_xor_mask, template.byte_offset))
        if unsupported:
            return CompilationResult(
                status="unsupported",
                backend_id=capability.backend_id,
                unsupported=tuple(sorted(unsupported)),
                reason="required workload capabilities are not supported by the backend",
            )
        return CompilationResult(
            status="ok",
            backend_id=capability.backend_id,
            workload=CompiledWorkload(self.name, capability.backend_id, tuple(requests)),
        )

    def write_json(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.as_dict(), indent=2, ensure_ascii=True) + "\n", encoding="utf-8")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "WorkloadIR":
        blocks = []
        for raw in data["blocks"]:
            relation = raw.get("address_relation", {})
            timing = raw.get("timing", {})
            precondition = raw.get("precondition", {})
            blocks.append(
                SemanticBlock(
                    block_id=raw["block_id"],
                    kind=raw["kind"],
                    requests=tuple(RequestSpec(**request) for request in raw["requests"]),
                    address_relation=AddressRelation(
                        relation=relation.get("relation", "concrete"),
                        banks=tuple(relation.get("banks", ())),
                        rows=tuple(relation.get("rows", ())),
                        columns=tuple(relation.get("columns", ())),
                        window=relation.get("window", 2),
                        parameters=relation.get("parameters", {}),
                    ),
                    timing=TimingPolicy(**timing),
                    precondition=Precondition(
                        requires=tuple(precondition.get("requires", ())),
                        fields=precondition.get("fields", {}),
                    ),
                    postcondition=raw.get("postcondition", {}),
                    required_capabilities=frozenset(raw.get("required_capabilities", {"request_stream"})),
                    intended_families=tuple(raw.get("intended_families", ())),
                    metadata=raw.get("metadata", {}),
                )
            )
        return cls(
            name=data["name"],
            blocks=tuple(blocks),
            schema_version=data.get("schema_version", "stage1"),
            metadata=data.get("metadata", {}),
        )

    @classmethod
    def read_json(cls, path: Path) -> "WorkloadIR":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))


@dataclass(frozen=True)
class CompilationResult:
    status: str
    backend_id: str
    workload: CompiledWorkload | None = None
    unsupported: tuple[str, ...] = ()
    reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "backend_id": self.backend_id,
            "workload": None if self.workload is None else self.workload.as_dict(),
            "unsupported": list(self.unsupported),
            "reason": self.reason,
        }
