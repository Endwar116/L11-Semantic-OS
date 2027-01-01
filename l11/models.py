"""Core data types and enums for L11 Semantic OS runtime."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class SafetyLevel(Enum):
    """SIC Kernel safety classification bands."""

    NOISE = "NOISE"
    ASSET = "ASSET"
    CRITICAL = "CRITICAL"
    FAILSAFE_LOCKDOWN = "FAILSAFE_LOCKDOWN"


class EntropyProvider(Enum):
    """Anomaly / randomness estimation provider."""

    OFFLINE_RANDOMNESS = "offline_byte_randomness"
    OFFLINE_FALLBACK_UNIMPLEMENTED = "offline_randomness_fallback_unimplemented"
    OPENAI = "openai"
    ZLIB_PRIMARY = "zlib_primary"
    ZLIB_FALLBACK = "zlib_fallback"
    SHANNON_SHORT = "shannon_short"


class RouteMode(Enum):
    """Execution routing decision made by L11 Gravity Gate."""

    FAST = "fast"
    COUNCIL = "council"
    BLOCKED = "blocked"


class RunStatus(Enum):
    """Final delivery status of an L11 runtime execution."""

    DELIVERED = "delivered"
    REJECTED = "rejected"
    LOCKDOWN = "lockdown"
    ESCALATED = "escalated"
    HELD = "held"
    REVISION_EXHAUSTED = "revision_exhausted"


@dataclass
class EncodingCheckResult:
    """Result from the Pre-Entropy Encoding Gate."""

    unmeasurable: bool
    reason_code: str
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ZlibEntropyEstimate:
    """Offline byte/character randomness estimate produced without external network calls."""

    compressed_size: int
    original_size: int
    compression_ratio: float
    entropy_estimate: float
    note: str = "Offline byte-randomness proxy (decoupled from SIC 4D semantic entropy)"


@dataclass
class EntropyResult:
    """Result from SIC Kernel pre-inference anomaly/randomness check."""

    entropy: float
    safety_level: SafetyLevel
    entropy_provider: str
    metric_name: str = "offline_byte_randomness_proxy"
    embedding_path_implemented: bool = False
    embedding: Optional[List[float]] = None
    semantic_density: Optional[float] = None
    zlib_estimate: Optional[ZlibEntropyEstimate] = None
    encoding_unmeasurable: bool = False
    encoding_reason: Optional[str] = None


@dataclass
class CircuitBreakerResult:
    """Circuit breaker verdict from SIC Kernel."""

    blocked: bool
    reason: str
    entropy: float
    threshold: float
    safety_level: SafetyLevel
    message: str
    interface_type: str = "external"
    incident_id: Optional[str] = None
    payload: Optional[Dict[str, Any]] = None


@dataclass
class IntentTree:
    """Structured pre-intent analysis produced by L11 Kernel."""

    intent_density: float
    explicit_vector: str
    implicit_vector: str
    deep_vector: str
    requires_council: bool
    constraints: List[str] = field(default_factory=list)
    parser_mode: str = "heuristic"
    raw_output: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "intent_density": self.intent_density,
            "explicit_vector": self.explicit_vector,
            "implicit_vector": self.implicit_vector,
            "deep_vector": self.deep_vector,
            "requires_council": self.requires_council,
            "constraints": list(self.constraints),
            "parser_mode": self.parser_mode,
        }


@dataclass
class ModelResponse:
    """Normalized response from any L11 LLM provider."""

    text: str
    model: str
    family: str
    role: str = "assistant"
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0
    raw: Optional[Dict[str, Any]] = None

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass
class CouncilResult:
    """Output of parallel Multi-Model Council execution and convergence."""

    synthesized: ModelResponse
    member_responses: Dict[str, ModelResponse] = field(default_factory=dict)
    failed_members: Dict[str, str] = field(default_factory=dict)


@dataclass
class GateDecision:
    """Decision returned by an attached pre-route or post-execute plugin."""

    plugin: str
    action: str  # "ALLOW" | "REVISE" | "ESCALATE" | "HOLD" | "REJECT" | "LOCKDOWN"
    reason: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    revision_instructions: Optional[str] = None


@dataclass
class RunRequest:
    """Input payload for L11Runtime.run().

    Note on ``task_deliverable``: only effective on the **first round** recorded
    for a given ``task_id``. Subsequent rounds reusing the same ``task_id`` keep
    the initially locked ``task.deliverable`` (SIC-JS 4.1 D-05), and supplying a
    different non-empty ``task_deliverable`` on a later round records a visible
    audit conflict rather than overwriting or silently merging.
    """

    message: str
    request_id: str = ""
    user: str = "user"
    interface_type: str = "external"  # "external" | "internal"
    task_id: Optional[str] = None
    task_priority: Optional[str] = None  # e.g. "P0" | "P1" | "P2"
    task_deliverable: Optional[str] = None  # Applied ONLY on round 1 of task_id
    parent_task_id: Optional[str] = None
    relation_links: List[Dict[str, Any]] = field(default_factory=list)
    risk_signals: Optional[Dict[str, Optional[bool]]] = None
    user_tier_override: Optional[str] = None
    deliverables: List[Dict[str, Any]] = field(default_factory=list)
    requirements: List[Dict[str, str]] = field(default_factory=list)
    evidence: List[Dict[str, str]] = field(default_factory=list)
    evidence_bundle: Optional[Dict[str, Any]] = None
    approval_refs: List[str] = field(default_factory=list)
    environment: Optional[str] = None
    tool_permissions: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RunContext:
    """Mutable execution context passed through L11 pipeline stages and plugins."""

    request: RunRequest
    attempt: int = 1
    encoding: Optional[EncodingCheckResult] = None
    entropy: Optional[EntropyResult] = None
    circuit_breaker: Optional[CircuitBreakerResult] = None
    intent: Optional[IntentTree] = None
    route: RouteMode = RouteMode.FAST
    active_prompt: str = ""
    response: Optional[ModelResponse] = None
    council: Optional[CouncilResult] = None
    gate_decisions: List[GateDecision] = field(default_factory=list)
    plugin_state: Dict[str, Any] = field(default_factory=dict)
    trace: List[Dict[str, Any]] = field(default_factory=list)
    ledger_attached: bool = False
    task_id_valid: bool = False
    persisted_high_water_tier: Optional[str] = None
    compound_floor_tier: Optional[str] = None
    producer_providers: List[Any] = field(default_factory=list)

    def add_trace(self, stage: str, status: str, **data: Any) -> None:
        entry = {"stage": stage, "attempt": self.attempt, "status": status}
        if data:
            entry["data"] = data
        self.trace.append(entry)


@dataclass
class RunResult:
    """Structured final output returned by L11Runtime.run()."""

    request_id: str
    status: RunStatus
    output: str
    route: RouteMode
    attempts: int
    intent: Optional[IntentTree] = None
    entropy: Optional[EntropyResult] = None
    circuit_breaker: Optional[CircuitBreakerResult] = None
    council: Optional[CouncilResult] = None
    gate_decisions: List[GateDecision] = field(default_factory=list)
    escalation_payload: Optional[Dict[str, Any]] = None
    chain_receipt: Optional[Dict[str, Any]] = None
    plugin_state: Dict[str, Any] = field(default_factory=dict)
    trace: List[Dict[str, Any]] = field(default_factory=list)
    latency_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "status": self.status.value,
            "output": self.output,
            "route": self.route.value,
            "attempts": self.attempts,
            "intent": self.intent.to_dict() if self.intent else None,
            "entropy": {
                "entropy": self.entropy.entropy,
                "safety_level": self.entropy.safety_level.value,
                "provider": self.entropy.entropy_provider,
                "encoding_unmeasurable": self.entropy.encoding_unmeasurable,
                "encoding_reason": self.entropy.encoding_reason,
            } if self.entropy else None,
            "gate_decisions": [
                {
                    "plugin": d.plugin,
                    "action": d.action,
                    "reason": d.reason,
                    "details": d.details,
                }
                for d in self.gate_decisions
            ],
            "escalation_payload": self.escalation_payload,
            "chain_receipt": self.chain_receipt,
            "latency_ms": round(self.latency_ms, 2),
            "trace": self.trace,
        }


@dataclass
class SubtaskSpec:
    """Single decomposed subtrack inside a CompoundIntentPlan (Phase 4 D-03)."""

    subtask_id: str
    label: str
    text: str
    shared_preamble: str
    intent: IntentTree
    coupled_to_siblings: bool = False
    coupling_reasons: List[str] = field(default_factory=list)
    inherited_floor_tier: Optional[str] = None
    extracted_signals: Dict[str, Optional[bool]] = field(default_factory=dict)


@dataclass
class CompoundIntentPlan:
    """Decomposed multi-subtrack plan preserving `shared_preamble` verbatim (D-03)."""

    raw_message: str
    shared_preamble: str
    subtasks: List[SubtaskSpec]
    is_compound: bool
    explicit_track_headers: bool = False
    whole_pack_floor_tier: str = "L2"
    whole_pack_signals: Dict[str, Optional[bool]] = field(default_factory=dict)


@dataclass
class CompoundRunResult:
    """Fail-closed aggregated output of `L11Runtime.run_compound()` (D-03 & D-04)."""

    parent_task_id: Optional[str]
    status: RunStatus
    all_delivered: bool
    plan: CompoundIntentPlan
    subtrack_results: List[RunResult] = field(default_factory=list)
    blocked_subtracks: List[str] = field(default_factory=list)
    parent_chain_receipt: Optional[Dict[str, Any]] = None
    latency_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "parent_task_id": self.parent_task_id,
            "status": self.status.value,
            "all_delivered": self.all_delivered,
            "blocked_subtracks": list(self.blocked_subtracks),
            "shared_preamble": self.plan.shared_preamble,
            "whole_pack_floor_tier": self.plan.whole_pack_floor_tier,
            "subtracks": [
                {
                    "subtask_id": spec.subtask_id,
                    "label": spec.label,
                    "coupled_to_siblings": spec.coupled_to_siblings,
                    "coupling_reasons": list(spec.coupling_reasons),
                    "inherited_floor_tier": spec.inherited_floor_tier,
                    "result": res.to_dict(),
                }
                for spec, res in zip(self.plan.subtasks, self.subtrack_results)
            ],
            "parent_chain_receipt": self.parent_chain_receipt,
            "latency_ms": round(self.latency_ms, 2),
        }
