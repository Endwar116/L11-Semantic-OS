"""Standalone L11 Semantic OS Runtime Orchestrator (zero n8n, stdlib-only).

Runs 100% independently without BRSCP, and supports clean runtime composition
(`attach` / `detach`) with BRSCP or any custom `L11Plugin`.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Union

from .council import CouncilMember, DEFAULT_ROLE_PROMPTS, MultiModelCouncil
from .encoding_gate import check_encoding
from .hooks import L11Plugin
from .intent import IntentParser
from .models import (
    CompoundRunResult,
    GateDecision,
    RouteMode,
    RunContext,
    RunRequest,
    RunResult,
    RunStatus,
    SafetyLevel,
)
from .providers import BaseProvider, MockProvider
from .sic_kernel import SICConfig, SICKernel
from .sicjs_chain import SICJSChainLedger

_STATUS_SEVERITY = {
    RunStatus.DELIVERED: 0,
    RunStatus.REVISION_EXHAUSTED: 1,
    RunStatus.HELD: 2,
    RunStatus.ESCALATED: 3,
    RunStatus.REJECTED: 4,
    RunStatus.LOCKDOWN: 5,
}


@dataclass
class L11Config:
    """Configuration for L11Runtime."""

    density_threshold: float = 0.80
    max_revisions: int = 2
    fast_system_prompt: str = (
        "You are the L11 Standard Response Unit. Provide a concise, accurate response."
    )
    sic_config: Optional[SICConfig] = None


class L11Runtime:
    """Pure-Python L11 Semantic OS runtime with pluggable governance hooks."""

    def __init__(
        self,
        *,
        fast_provider: Optional[BaseProvider] = None,
        council: Optional[MultiModelCouncil] = None,
        intent_parser: Optional[IntentParser] = None,
        sic_kernel: Optional[SICKernel] = None,
        chain_ledger: Optional[SICJSChainLedger] = None,
        plugins: Optional[List[L11Plugin]] = None,
        config: Optional[L11Config] = None,
    ) -> None:
        self.config = config or L11Config()
        self.fast_provider = fast_provider or MockProvider(model="gpt-4o-mini-mock", family="openai")
        self.council = council
        self.intent_parser = intent_parser or IntentParser(
            density_threshold=self.config.density_threshold,
        )
        self.sic_kernel = sic_kernel or SICKernel(self.config.sic_config)
        self.chain_ledger = chain_ledger
        self._plugins: List[L11Plugin] = []
        for plugin in plugins or []:
            self.attach(plugin)

    @classmethod
    def create_default_mock(
        cls,
        *,
        chain_log_path: Optional[str] = None,
        density_threshold: float = 0.80,
    ) -> "L11Runtime":
        """Convenience factory for offline testing / demos with heterogeneous mock council."""
        fast = MockProvider(model="gpt-4o-mini-mock", family="openai")
        members = [
            CouncilMember("structure", DEFAULT_ROLE_PROMPTS["structure"], MockProvider(model="gpt-4o-mock", family="openai")),
            CouncilMember("narrative", DEFAULT_ROLE_PROMPTS["narrative"], MockProvider(model="claude-3.5-mock", family="anthropic")),
            CouncilMember("information", DEFAULT_ROLE_PROMPTS["information"], MockProvider(model="gemini-2.0-mock", family="google")),
        ]
        council = MultiModelCouncil(
            members=members,
            convergence_provider=MockProvider(model="gpt-4o-convergence-mock", family="openai"),
        )
        ledger = SICJSChainLedger(chain_log_path) if chain_log_path else None
        return cls(
            fast_provider=fast,
            council=council,
            chain_ledger=ledger,
            config=L11Config(density_threshold=density_threshold),
        )

    # ── Pluggable Attach / Detach ("拆合") ───────────────────────────────────

    def attach(self, plugin: L11Plugin) -> "L11Runtime":
        """Attach a plugin (replaces existing plugin with the same name)."""
        self.detach(plugin.name)
        self._plugins.append(plugin)
        return self

    def detach(self, name: str) -> bool:
        """Detach a plugin by name. Returns True if removed."""
        before = len(self._plugins)
        self._plugins = [p for p in self._plugins if p.name != name]
        return len(self._plugins) < before

    def list_plugins(self) -> List[str]:
        return [p.name for p in self._plugins]

    def get_plugin(self, name: str) -> Optional[L11Plugin]:
        for p in self._plugins:
            if p.name == name:
                return p
        return None

    def create_subtrack_request(
        self,
        parent_task_id: str,
        message: str,
        *,
        code: str = "ST",
        task_deliverable: Optional[str] = None,
        **kwargs: Any,
    ) -> RunRequest:
        """Build a RunRequest for a compound subtrack with its own child task.id.

        Requires an attached ``chain_ledger`` (fail-closed: without a ledger
        unique monotonic child IDs and parent existence cannot be verified).
        Persists a reservation for the minted ``task_id`` before ``run()`` so
        pre-creating multiple subtracks never collides (D-05 丙1–丙3).
        """
        if self.chain_ledger is None:
            raise ValueError(
                "Cannot create subtrack request without an attached chain_ledger "
                "(unique child task_id and parent verification require a ledger)."
            )
        if not SICJSChainLedger.is_valid_task_id(parent_task_id):
            raise ValueError(f"Invalid parent_task_id for SIC-JS 4.1: {parent_task_id!r}")
        child_task_id = self.chain_ledger.mint_subtrack_task_id(parent_task_id, code=code)
        return RunRequest(
            message=message,
            task_id=child_task_id,
            parent_task_id=parent_task_id,
            task_deliverable=task_deliverable,
            **kwargs,
        )

    def _allocate_parent_task_id(self, requested: Optional[str]) -> str:
        assert self.chain_ledger is not None
        if requested and self.chain_ledger.is_valid_task_id(requested):
            return requested
        used = set()
        max_serial = 0
        for row in self.chain_ledger.read_entries():
            pkt = row.get("packet")
            if isinstance(pkt, dict) and isinstance(pkt.get("task"), dict):
                tid = pkt["task"].get("id")
                if isinstance(tid, str):
                    used.add(tid)
                    if tid.startswith("LOS-CP-"):
                        tail = tid[len("LOS-CP-"):]
                        if tail.isdigit():
                            max_serial = max(max_serial, int(tail))
        serial = max_serial + 1
        while serial <= 999:
            cand = f"LOS-CP-{serial}"
            if cand not in used:
                return cand
            serial += 1
        raise ValueError("Exhausted LOS-CP-1..999 parent task serial range")

    # ── Pipeline Execution ───────────────────────────────────────────────────

    def run_compound(
        self,
        request: Union[str, RunRequest],
        *,
        parent_task_id: Optional[str] = None,
    ) -> CompoundRunResult:
        """Decompose and execute a single (possibly dual-gravity) prompt end-to-end (D-03 & D-04).

        - Preserves `shared_preamble` verbatim across all subtracks.
        - Evaluates whole-pack risk first as a floor; subtracks with shared
          state, named resources, or sequential dependencies inherit that floor
          (anti-smurfing), while strictly certified, uncoupled low-risk
          subtracks may take the fast path.
        - When `chain_ledger` is attached, records a parent orchestration packet
          and pre-allocates distinct monotonic child `task.id`s linked via
          `relation.links` (`sic:subtask_of`).
        - Fail-closed aggregate status: if ANY subtrack is blocked/held/rejected/
          escalated/lockdown/revision_exhausted, overall `status` is NEVER
          `DELIVERED` and `all_delivered` is `False`.
        """
        t0 = time.perf_counter()
        req = RunRequest(message=request) if isinstance(request, str) else request
        if not req.request_id:
            req.request_id = f"l11-cp-{uuid.uuid4().hex[:10]}"

        # Whole-pack encoding gate check before decomposition
        enc_whole = check_encoding(req.message)
        if enc_whole.unmeasurable:
            single_res = self._run_internal(req)
            empty_plan = self.intent_parser.decompose("")
            return CompoundRunResult(
                parent_task_id=req.task_id,
                status=single_res.status,
                all_delivered=False,
                plan=empty_plan,
                subtrack_results=[single_res],
                blocked_subtracks=["whole_pack"],
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

        plan = self.intent_parser.decompose(
            req.message,
            environment=req.environment,
            tool_permissions=list(req.tool_permissions),
        )

        # Record parent orchestration root in ledger & pre-allocate distinct child task IDs
        resolved_parent_tid: Optional[str] = None
        parent_receipt: Optional[Dict[str, Any]] = None
        if self.chain_ledger is not None:
            resolved_parent_tid = self._allocate_parent_task_id(parent_task_id or req.task_id)
            parent_req = RunRequest(
                message=req.message,
                request_id=f"{req.request_id}-root",
                user=req.user,
                interface_type=req.interface_type,
                task_id=resolved_parent_tid,
                task_priority=req.task_priority,
                task_deliverable=(
                    req.task_deliverable
                    or f"Compound orchestration root for {resolved_parent_tid} ({len(plan.subtasks)} subtracks)"
                ),
            )
            parent_ctx = RunContext(
                request=parent_req,
                route=RouteMode.FAST,
                ledger_attached=True,
                task_id_valid=True,
            )
            parent_receipt = self.chain_ledger.record_run(
                parent_ctx,
                RunStatus.DELIVERED,
                (
                    f"Decomposed compound prompt into {len(plan.subtasks)} subtracks "
                    f"(whole_pack_floor={plan.whole_pack_floor_tier}, "
                    f"shared_preamble_bytes={len(plan.shared_preamble.encode('utf-8'))})"
                ),
                attached_plugins=self.list_plugins(),
            )

        subtrack_overrides = (
            req.metadata.get("subtrack_overrides")
            if isinstance(req.metadata.get("subtrack_overrides"), dict)
            else {}
        )

        # Pre-create ALL subtrack requests before execution (D-05 丙1 persistent reservation)
        prepared_requests: List[tuple[Any, RunRequest]] = []
        for spec in plan.subtasks:
            override = subtrack_overrides.get(spec.subtask_id) or {}
            sub_meta = dict(req.metadata)
            sub_meta.pop("subtrack_overrides", None)
            sub_meta["shared_preamble"] = spec.shared_preamble
            sub_meta["subtrack_id"] = spec.subtask_id
            sub_meta["subtrack_label"] = spec.label
            sub_meta["coupled_to_siblings"] = spec.coupled_to_siblings
            if spec.coupling_reasons:
                sub_meta["coupling_reasons"] = list(spec.coupling_reasons)

            sub_deliverables = list(override.get("deliverables", []))
            sub_requirements = list(override.get("requirements", []))
            sub_evidence = list(override.get("evidence", []))
            if not sub_deliverables and spec.inherited_floor_tier == "L2" and req.deliverables:
                sub_deliverables = list(req.deliverables)
            if not sub_requirements and spec.inherited_floor_tier == "L2" and req.requirements:
                sub_requirements = list(req.requirements)
            if not sub_evidence and spec.inherited_floor_tier == "L2" and req.evidence:
                sub_evidence = list(req.evidence)

            common_kwargs: Dict[str, Any] = {
                "request_id": f"{req.request_id}-{spec.subtask_id}",
                "user": req.user,
                "interface_type": req.interface_type,
                "task_priority": override.get("task_priority", req.task_priority),
                "risk_signals": override.get("risk_signals", req.risk_signals),
                "user_tier_override": override.get("user_tier_override", req.user_tier_override),
                "deliverables": sub_deliverables,
                "requirements": sub_requirements,
                "evidence": sub_evidence,
                "evidence_bundle": override.get("evidence_bundle", req.evidence_bundle if spec.inherited_floor_tier == "L2" else None),
                "approval_refs": list(override.get("approval_refs", req.approval_refs)),
                "environment": override.get("environment", req.environment),
                "tool_permissions": list(override.get("tool_permissions", req.tool_permissions)),
                "metadata": sub_meta,
            }
            if resolved_parent_tid is not None:
                sub_req = self.create_subtrack_request(
                    resolved_parent_tid,
                    spec.text,
                    task_deliverable=override.get(
                        "task_deliverable",
                        f"Subtrack {spec.subtask_id} ({spec.label})",
                    ),
                    **common_kwargs,
                )
            else:
                sub_req = RunRequest(
                    message=spec.text,
                    task_deliverable=override.get(
                        "task_deliverable",
                        f"Subtrack {spec.subtask_id} ({spec.label})",
                    ),
                    **common_kwargs,
                )
            prepared_requests.append((spec, sub_req))

        subtrack_results: List[RunResult] = []
        blocked_subtracks: List[str] = []
        worst_status = RunStatus.DELIVERED

        for spec, sub_req in prepared_requests:
            res = self._run_internal(sub_req, compound_floor_tier=spec.inherited_floor_tier)
            subtrack_results.append(res)
            if res.status != RunStatus.DELIVERED:
                blocked_subtracks.append(spec.subtask_id)
                if _STATUS_SEVERITY[res.status] > _STATUS_SEVERITY[worst_status]:
                    worst_status = res.status

        return CompoundRunResult(
            parent_task_id=resolved_parent_tid,
            status=worst_status,
            all_delivered=(len(blocked_subtracks) == 0),
            plan=plan,
            subtrack_results=subtrack_results,
            blocked_subtracks=blocked_subtracks,
            parent_chain_receipt=parent_receipt,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def run(self, request: Union[str, RunRequest]) -> RunResult:
        return self._run_internal(request, compound_floor_tier=None)

    def _run_internal(
        self,
        request: Union[str, RunRequest],
        *,
        compound_floor_tier: Optional[str] = None,
    ) -> RunResult:
        t0 = time.perf_counter()
        req = RunRequest(message=request) if isinstance(request, str) else request
        if not req.request_id:
            req.request_id = f"l11-{uuid.uuid4().hex[:12]}"

        task_id_valid = bool(
            self.chain_ledger is not None
            and self.chain_ledger.is_valid_task_id(req.task_id)
        )
        ctx = RunContext(
            request=req,
            ledger_attached=self.chain_ledger is not None,
            task_id_valid=task_id_valid,
            persisted_high_water_tier=(
                self.chain_ledger.get_effective_high_water_tier(req.task_id, req.parent_task_id)
                if task_id_valid and self.chain_ledger is not None
                else None
            ),
            compound_floor_tier=compound_floor_tier,
        )

        # Stage 1: Pre-Entropy Encoding Gate + SIC Kernel Circuit Breaker
        ctx.encoding = check_encoding(req.message)
        ctx.circuit_breaker = self.sic_kernel.check_circuit_breaker(
            req.message,
            interface_type=req.interface_type,
        )
        ctx.entropy = self.sic_kernel.calculate_entropy(
            req.message,
            interface_type=req.interface_type,
        ) if not ctx.encoding.unmeasurable else None
        ctx.add_trace(
            "sic_kernel",
            "blocked" if ctx.circuit_breaker.blocked else "passed",
            safety_level=ctx.circuit_breaker.safety_level.value,
            encoding_reason=ctx.encoding.reason_code,
        )

        if ctx.circuit_breaker.blocked:
            ctx.route = RouteMode.BLOCKED
            status = (
                RunStatus.LOCKDOWN
                if (
                    req.interface_type == "internal"
                    or ctx.circuit_breaker.safety_level == SafetyLevel.FAILSAFE_LOCKDOWN
                    and ctx.circuit_breaker.incident_id is not None
                )
                else RunStatus.REJECTED
            )
            esc_payload = self._format_escalation(
                ctx,
                ctx.circuit_breaker.reason,
                {"circuit_breaker": ctx.circuit_breaker.payload or {"message": ctx.circuit_breaker.message}},
            )
            return self._finalize(ctx, status, ctx.circuit_breaker.message, t0, escalation_payload=esc_payload)

        # Stage 2: L11 Pre-Intent Extraction (Layer -1)
        ctx.intent = self.intent_parser.parse(req.message)
        ctx.add_trace(
            "intent_parser",
            "ok",
            density=ctx.intent.intent_density,
            requires_council=ctx.intent.requires_council,
            mode=ctx.intent.parser_mode,
        )

        # Stage 3: Pre-Route Plugin Hooks (e.g. BRSCP Risk Tiering & ISAG-1)
        for plugin in self._plugins:
            decision = plugin.on_pre_route(ctx)
            if decision is not None:
                ctx.gate_decisions.append(decision)
                ctx.add_trace(f"pre_route:{plugin.name}", decision.action, reason=decision.reason)
                if decision.action in ("ESCALATE", "HOLD", "REJECT", "LOCKDOWN"):
                    ctx.route = RouteMode.BLOCKED
                    status = self._decision_to_status(decision.action)
                    esc = self._format_escalation(ctx, decision.reason, decision.details)
                    return self._finalize(ctx, status, decision.reason, t0, escalation_payload=esc)

        # Stage 4: Gravity Gate (Density Check -> Fast vs Multi-Model Council)
        use_council = (
            self.council is not None
            and (
                ctx.intent.requires_council
                or ctx.intent.intent_density > self.config.density_threshold
            )
        )
        ctx.route = RouteMode.COUNCIL if use_council else RouteMode.FAST
        ctx.add_trace("gravity_gate", ctx.route.value, density=ctx.intent.intent_density)

        # Stage 5 & 6: Execute + Post-Execute Verification (bounded revision loop)
        max_attempts = 1 + max(0, self.config.max_revisions)
        revision_note = ""

        for attempt in range(1, max_attempts + 1):
            ctx.attempt = attempt

            base_prompt = req.message
            if revision_note:
                base_prompt = (
                    f"{req.message}\n\n"
                    f"[REVISION REQUIRED — Attempt {attempt}]\n"
                    f"{revision_note}"
                )

            prompt = base_prompt
            for plugin in self._plugins:
                prompt = plugin.on_build_prompt(ctx, prompt)
            ctx.active_prompt = prompt

            # Execute via Council or Fast Path
            if ctx.route == RouteMode.COUNCIL and self.council is not None:
                # Keep protocol instructions appended at the very end for Convergence too
                protocol_suffix = ""
                if len(prompt) > len(base_prompt) and prompt.startswith(base_prompt):
                    protocol_suffix = prompt[len(base_prompt):].lstrip("-\n ")
                ctx.council = self.council.execute(
                    prompt=prompt,
                    intent=ctx.intent,
                    convergence_suffix=protocol_suffix,
                )
                ctx.response = ctx.council.synthesized
                ctx.producer_providers = [
                    m.provider
                    for m in self.council.members
                    if m.name in ctx.council.member_responses
                ] + [self.council.convergence_provider]
            else:
                ctx.response = self.fast_provider.generate(
                    prompt,
                    system=self.config.fast_system_prompt,
                )
                ctx.producer_providers = [self.fast_provider]

            ctx.add_trace(
                "execute",
                "ok",
                route=ctx.route.value,
                model=ctx.response.model,
                family=ctx.response.family,
                tokens=ctx.response.total_tokens,
            )

            # Run Post-Execute Plugins (intersection semantics: ALL must allow)
            decisions: List[GateDecision] = []
            for plugin in self._plugins:
                dec = plugin.on_post_execute(ctx)
                if dec is not None:
                    decisions.append(dec)
                    ctx.gate_decisions.append(dec)
                    ctx.add_trace(f"post_execute:{plugin.name}", dec.action, reason=dec.reason)

            blocking = [d for d in decisions if d.action in ("ESCALATE", "HOLD", "REJECT", "LOCKDOWN")]
            if blocking:
                first = blocking[0]
                status = self._decision_to_status(first.action)
                esc = self._format_escalation(ctx, first.reason, first.details)
                return self._finalize(ctx, status, ctx.response.text, t0, escalation_payload=esc)

            revisions = [d for d in decisions if d.action == "REVISE"]
            if revisions:
                if attempt < max_attempts:
                    revision_note = "\n".join(
                        d.revision_instructions or d.reason for d in revisions
                    )
                    continue
                esc = self._format_escalation(
                    ctx,
                    f"Revision budget exhausted after {attempt} attempts: {revisions[0].reason}",
                    {"decisions": [d.details for d in revisions]},
                )
                return self._finalize(
                    ctx,
                    RunStatus.REVISION_EXHAUSTED,
                    ctx.response.text,
                    t0,
                    escalation_payload=esc,
                )

            # All plugins allowed (or standalone mode with no plugins)
            return self._finalize(ctx, RunStatus.DELIVERED, ctx.response.text, t0)

        # Unreachable defensive fallback
        return self._finalize(ctx, RunStatus.ESCALATED, "", t0)

    def _decision_to_status(self, action: str) -> RunStatus:
        return {
            "ESCALATE": RunStatus.ESCALATED,
            "HOLD": RunStatus.HELD,
            "REJECT": RunStatus.REJECTED,
            "LOCKDOWN": RunStatus.LOCKDOWN,
        }.get(action, RunStatus.ESCALATED)

    def _format_escalation(
        self,
        ctx: RunContext,
        reason: str,
        details: Dict[str, Any],
    ) -> Dict[str, Any]:
        for plugin in self._plugins:
            formatted = plugin.on_escalate(ctx, reason, details)
            if formatted is not None:
                return formatted
        return {
            "status": "escalation_required",
            "request_id": ctx.request.request_id,
            "reason": reason,
            "details": details,
        }

    def _finalize(
        self,
        ctx: RunContext,
        status: RunStatus,
        output: str,
        t0: float,
        *,
        escalation_payload: Optional[Dict[str, Any]] = None,
    ) -> RunResult:
        chain_receipt = None
        if self.chain_ledger is not None:
            verifiers = list(ctx.plugin_state.get("verifier_refs") or [])
            if "approval_refs" in ctx.plugin_state:
                ctx.plugin_state["_security_ignored_plugin_approval_refs"] = True
                ctx.add_trace("security", "ignored_plugin_approval_refs")
            approvals = list(ctx.request.approval_refs)
            evidences = list(ctx.plugin_state.get("evidence_refs") or [])
            chain_receipt = self.chain_ledger.record_run(
                ctx,
                status,
                output,
                attached_plugins=self.list_plugins(),
                approval_refs=approvals,
                external_verifier_refs=verifiers,
                evidence_refs=evidences,
            )
            ctx.add_trace(
                "sicjs41_chain",
                "written" if chain_receipt.get("written") else "failed",
                seq=chain_receipt.get("seq"),
                hash=chain_receipt.get("hash"),
            )

        return RunResult(
            request_id=ctx.request.request_id,
            status=status,
            output=output,
            route=ctx.route,
            attempts=ctx.attempt,
            intent=ctx.intent,
            entropy=ctx.entropy,
            circuit_breaker=ctx.circuit_breaker,
            council=ctx.council,
            gate_decisions=ctx.gate_decisions,
            escalation_payload=escalation_payload,
            chain_receipt=chain_receipt,
            plugin_state=dict(ctx.plugin_state),
            trace=ctx.trace,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
