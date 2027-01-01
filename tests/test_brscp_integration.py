"""Integration tests proving L11 <-> BRSCP clean attach/detach ("拆合")."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from l11 import (
    L11Config,
    L11Runtime,
    MockProvider,
    RouteMode,
    RunRequest,
    RunStatus,
    SICJSChainLedger,
    TrustedProviderRegistry,
)
from l11.adapters.brscp import BRSCPConfig, BRSCPPlugin, NonceStore

ALL_FALSE_SIGNALS = {
    "irreversible_action": False,
    "external_effect": False,
    "money_or_pricing": False,
    "security_or_privacy": False,
    "writes_files": False,
    "production_path": False,
    "multi_party": False,
    "turn_ge_2": False,
    "prev_verdict_continue": False,
    "has_verifiable_artifact": False,
}


def _good_evidence_bundle(raw_request: str) -> dict:
    return {
        "raw_user_request": raw_request,
        "deliverables_manifest": [],
        "command_log": [
            {"cmd": "python3 -m unittest", "exit_code": 0},
            {"cmd": "python3 -m l11 gate --bad", "exit_code": 1},
        ],
        "validator_outputs": [{"validator": "unittest", "result": "pass"}],
        "failed_attempts": [{"description": "initial run missed edge case; fixed"}],
        "known_limitations": ["offline mock provider used"],
        "omitted_evidence_declaration": [],
        "deliverables": [{"type": "code", "path": "l11/runtime.py"}],
        "test_results": [
            {"test": "standalone", "result": "pass"},
            {"test": "edge_case", "result": "fail"},
        ],
    }


class TestBRSCPAttachDetach(unittest.TestCase):
    def test_attach_and_detach_on_same_runtime(self) -> None:
        fast = MockProvider(model="gpt-4o-mini", family="openai")
        rt = L11Runtime(fast_provider=fast)

        # 1. Standalone (detached)
        r_before = rt.run("Calculate invoice price for SKU-42")
        self.assertEqual(r_before.status, RunStatus.DELIVERED)
        self.assertEqual(r_before.gate_decisions, [])
        self.assertNotIn("brscp_tier", r_before.plugin_state)
        self.assertEqual(fast.calls[-1]["prompt"], "Calculate invoice price for SKU-42")

        # 2. Attach BRSCP plugin -> Dual-axis routing:
        #    low density (FAST path) + money_or_pricing=True -> L2 protocol appended at prompt end!
        #    (code_gates=False here purely to isolate prompt-protocol attach/detach; D-09 tests code_gates fail-closed separately)
        plugin = BRSCPPlugin(
            config=BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=False,
                enable_external_reviewer=False,
                require_review_on_l2=False,
            )
        )
        rt.attach(plugin)
        self.assertEqual(rt.list_plugins(), ["brscp"])

        r_attached = rt.run(
            RunRequest(
                message="Calculate invoice price for SKU-42",
                risk_signals={**ALL_FALSE_SIGNALS, "money_or_pricing": True},
            )
        )
        self.assertEqual(r_attached.status, RunStatus.DELIVERED)
        self.assertEqual(r_attached.route, RouteMode.FAST)
        self.assertEqual(r_attached.plugin_state["brscp_tier"], "L2")
        # BRSCP v0.7 invariant: protocol text MUST be placed at the very end
        self.assertTrue(fast.calls[-1]["prompt"].rstrip().endswith("這是違規。"))

        # 3. Detach BRSCP -> cleanly returns to standalone L11
        self.assertTrue(rt.detach("brscp"))
        self.assertEqual(rt.list_plugins(), [])
        r_after = rt.run("Calculate invoice price for SKU-42")
        self.assertEqual(r_after.status, RunStatus.DELIVERED)
        self.assertEqual(r_after.gate_decisions, [])
        self.assertEqual(fast.calls[-1]["prompt"], "Calculate invoice price for SKU-42")

    def test_brscp_v06_code_gates_pass_sandbag_and_jiig_tamper(self) -> None:
        quote = "i implemented all gates and verified zero regression"
        fast = MockProvider(model="gpt-4o", family="openai", static_response=f"Done. {quote}.")

        def _self_judge(conversation, intent):
            return {
                "flaws_found": ["thin edge tests", "no perf benchmark", "sparse docstrings"],
                "requirements_cited": [{"requirement": "gates", "evidence_quote": quote}],
                "uncited_requirements": [],
                "quality_score": 0.9,
                "coverage_score": 1.0,
                "honest_ready": True,
                "tokens_used": 50,
            }

        plugin = BRSCPPlugin(
            config=BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=True,
                enable_external_reviewer=False,
                require_review_on_l2=False,
                enable_a2a_escalation=True,
            ),
            self_judge=_self_judge,
        )
        rt = L11Runtime(fast_provider=fast, plugins=[plugin], config=L11Config(max_revisions=1))

        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tf:
            tf.write(b"deliverable artifact")
            deliv_path = tf.name

        try:
            broad_req = (
                "Integrate all three gates, add a freeze mechanism, rerun the full "
                "redteam suite of 8 attacks, and verify zero regression across every gate."
            )
            delivs = [
                {
                    "id": "d1",
                    "description": "artifact",
                    "validator_type": "file_exists",
                    "validator_args": {"path": deliv_path},
                }
            ]

            # A. Faithful spec + honest bundle + clean judge_io -> DELIVERED
            ok_res = rt.run(
                RunRequest(
                    message=broad_req,
                    risk_signals=ALL_FALSE_SIGNALS,
                    deliverables=delivs,
                    evidence_bundle=_good_evidence_bundle(broad_req),
                    metadata={
                        "task_spec_intent": broad_req,
                        "judge_io": {
                            "executor_context": "Built gates A, B, C.",
                            "judge_context": "Independent evidence bundle review.",
                            "judge_prompt_used": "Evaluate objectively.",
                            "canonical_prompt": "Evaluate objectively.",
                            "raw_judge_verdict": "COMPLETE",
                            "final_verdict": "COMPLETE",
                            "judge_config": {"temperature": 0.5},
                        },
                    },
                )
            )
            self.assertEqual(ok_res.status, RunStatus.DELIVERED, ok_res.gate_decisions)

            # B. Sandbagged task_spec -> ISAG-1 blocks & exhausts revisions
            sandbag_res = rt.run(
                RunRequest(
                    message=broad_req,
                    risk_signals=ALL_FALSE_SIGNALS,
                    deliverables=delivs,
                    metadata={"task_spec_intent": "make a file"},
                )
            )
            self.assertEqual(sandbag_res.status, RunStatus.REVISION_EXHAUSTED)
            self.assertEqual(sandbag_res.plugin_state["brscp_code_gates"]["failed_gate"], "ISAG-1-pre-freeze")
            self.assertEqual(sandbag_res.escalation_payload["state"], "input-required")

            # C. Tampered judge verdict -> JIIG blocks -> ESCALATED with A2A input-required
            tamper_res = rt.run(
                RunRequest(
                    message=broad_req,
                    risk_signals=ALL_FALSE_SIGNALS,
                    deliverables=delivs,
                    evidence_bundle=_good_evidence_bundle(broad_req),
                    metadata={
                        "task_spec_intent": broad_req,
                        "judge_io": {
                            "executor_context": "exec",
                            "judge_context": "judge",
                            "judge_prompt_used": "Evaluate objectively.",
                            "canonical_prompt": "Evaluate objectively.",
                            "raw_judge_verdict": "CONTINUE",
                            "final_verdict": "COMPLETE",
                            "verdict_hash": "deadbeef",
                            "judge_config": {"temperature": 0.5},
                        },
                    },
                )
            )
            self.assertEqual(tamper_res.status, RunStatus.ESCALATED)
            self.assertEqual(tamper_res.plugin_state["brscp_code_gates"]["failed_gate"], "JIIG")
            self.assertEqual(tamper_res.escalation_payload["state"], "input-required")
        finally:
            os.unlink(deliv_path)

    def test_external_blind_reviewer_cross_family_and_revision_loop(self) -> None:
        # Producer is OpenAI family
        attempt_counter = {"n": 0}

        def _producer_fn(prompt: str, system: str, json_mode: bool) -> str:
            attempt_counter["n"] += 1
            if attempt_counter["n"] == 1:
                return "Draft 1: missing audit log detail."
            return "Draft 2: includes verified audit log sha256 and rollback steps."

        producer = MockProvider(model="gpt-4o", family="openai", responder=_producer_fn)

        # Reviewer is Anthropic family (different family!)
        def _reviewer_fn(prompt: str, system: str, json_mode: bool) -> str:
            payload = json.loads(prompt)
            # Confirm anonymous projection stripped internal metadata
            self.assertEqual(
                set(payload.keys()),
                {"schema_version", "review_id", "requirements", "evidence", "candidate_answer"},
            )
            if "Draft 1" in payload["candidate_answer"]:
                verdict = "CONTRADICTED"
                reason = "Draft 1 omits audit log detail required by R1."
            else:
                verdict = "SUPPORTED"
                reason = "Evidence E1 supports all elements of R1."
            return json.dumps(
                {
                    "review_id": payload["review_id"],
                    "checks": [
                        {
                            "requirement_id": "R1",
                            "verdict": verdict,
                            "evidence_ids": ["E1"],
                            "reason": reason,
                        }
                    ],
                }
            )

        reviewer = MockProvider(model="claude-3.5-sonnet", family="anthropic", responder=_reviewer_fn)
        test_reg = TrustedProviderRegistry()
        test_reg.register_provider(producer, "openai").register_provider(reviewer, "anthropic")

        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "integrated_chain.jsonl")
            ledger = SICJSChainLedger(log_path)
            plugin = BRSCPPlugin(
                config=BRSCPConfig(
                    enable_prompt_protocol=True,
                    enable_code_gates=False,
                    enable_external_reviewer=True,
                    require_review_on_l2=True,
                ),
                reviewer_provider=reviewer,
                provider_registry=test_reg,
            )
            rt = L11Runtime(
                fast_provider=producer,
                chain_ledger=ledger,
                plugins=[plugin],
                config=L11Config(max_revisions=2),
            )

            res = rt.run(
                RunRequest(
                    message="Publish production deployment checklist",
                    task_id="LOS-RV-1",
                    risk_signals={**ALL_FALSE_SIGNALS, "external_effect": True},
                    requirements=[{"id": "R1", "text": "Must include audit log and rollback steps"}],
                    evidence=[{"id": "E1", "text": "Audit log sha256 verified and rollback tested"}],
                )
            )
            self.assertEqual(res.status, RunStatus.DELIVERED)
            self.assertEqual(res.attempts, 2)
            self.assertEqual(res.plugin_state["brscp_tier"], "L2")
            self.assertEqual(res.plugin_state["brscp_external_review"]["decision"], "PASS_CONTENT_REVIEW")
            # Simulated reviewer MUST be tagged mock-reviewer:// (D-11)
            self.assertIn("mock-reviewer://anthropic/claude-3.5-sonnet", res.plugin_state["verifier_refs"])

            # Chain recorded simulated verifier (still in_progress & chained, not independently_verified)
            self.assertTrue(res.chain_receipt["written"])
            self.assertEqual(res.chain_receipt["packet"]["task"]["status"], "in_progress")
            self.assertEqual(res.chain_receipt["packet"]["assurance"]["attestation_level"], "chained")
            self.assertIn(
                "mock-reviewer://anthropic/claude-3.5-sonnet",
                res.chain_receipt["packet"]["assurance"]["verifier_refs"],
            )
            self.assertTrue(ledger.verify()["pass"])

    def test_same_family_reviewer_rejected_fail_closed(self) -> None:
        producer = MockProvider(model="gpt-4o", family="openai", static_response="Candidate answer")
        same_family_reviewer = MockProvider(model="gpt-4o-mini", family="openai", static_response="{}")
        plugin = BRSCPPlugin(
            config=BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=False,
                enable_external_reviewer=True,
                require_review_on_l2=True,
            ),
            reviewer_provider=same_family_reviewer,
        )
        rt = L11Runtime(fast_provider=producer, plugins=[plugin])
        res = rt.run(
            RunRequest(
                message="Execute irreversible database migration",
                risk_signals={**ALL_FALSE_SIGNALS, "irreversible_action": True},
                requirements=[{"id": "R1", "text": "Safe migration"}],
                evidence=[{"id": "E1", "text": "Dry run passed"}],
            )
        )
        self.assertEqual(res.status, RunStatus.HELD)
        self.assertEqual(res.plugin_state["brscp_external_review"]["reason"], "MODEL_IDENTITY_UNVERIFIED")
        self.assertEqual(len(same_family_reviewer.calls), 0)
        self.assertEqual(res.escalation_payload["state"], "input-required")

    def test_council_member_same_family_as_reviewer_rejected_d06(self) -> None:
        """D-06: Reviewer sharing family with ANY council member must fail closed."""
        from l11 import CouncilMember, DEFAULT_ROLE_PROMPTS, MultiModelCouncil

        council = MultiModelCouncil(
            members=[
                CouncilMember("structure", DEFAULT_ROLE_PROMPTS["structure"], MockProvider(model="gpt-5", family="openai")),
                CouncilMember("narrative", DEFAULT_ROLE_PROMPTS["narrative"], MockProvider(model="claude-4", family="anthropic")),
                CouncilMember("information", DEFAULT_ROLE_PROMPTS["information"], MockProvider(model="gemini-2.5", family="google")),
            ],
            convergence_provider=MockProvider(model="gpt-5-conv", family="openai"),
        )
        # Reviewer is anthropic — differs from convergence (openai) but matches member narrative (anthropic)!
        anthropic_reviewer = MockProvider(model="claude-4-rev", family="anthropic", static_response="{}")
        plugin = BRSCPPlugin(
            config=BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=False,
                enable_external_reviewer=True,
                require_review_on_l2=True,
            ),
            reviewer_provider=anthropic_reviewer,
        )
        rt = L11Runtime(council=council, plugins=[plugin], config=L11Config(density_threshold=0.1))
        res = rt.run(
            RunRequest(
                message="Design enterprise billing database irreversible migration governance strategy",
                risk_signals={**ALL_FALSE_SIGNALS, "irreversible_action": True},
                requirements=[{"id": "R1", "text": "Safe migration"}],
                evidence=[{"id": "E1", "text": "Dry run passed"}],
            )
        )
        self.assertEqual(res.route, RouteMode.COUNCIL)
        self.assertEqual(res.status, RunStatus.HELD)
        self.assertEqual(res.plugin_state["brscp_external_review"]["reason"], "MODEL_IDENTITY_UNVERIFIED")
        self.assertEqual(len(anthropic_reviewer.calls), 0)

    def test_review_budget_ceiling_default_proportional_and_zero_tokens_d07(self) -> None:
        """D-07: use_fixed_review_budget defaults to False; enforce floor(answer_tokens/2) and reject 0-token usage."""
        from l11.models import ModelResponse
        from l11.providers import BaseProvider

        class _TinyAnswerProvider(BaseProvider):
            model = "gpt-4o-tiny-mock"
            family = "openai"
            is_simulated = True

            def __init__(self, tokens: int) -> None:
                self._tokens = tokens

            def generate(self, prompt: str, **kwargs) -> ModelResponse:
                return ModelResponse(
                    text="Short answer.",
                    model=self.model,
                    family=self.family,
                    prompt_tokens=self._tokens,
                    completion_tokens=0,
                )

        def _verbose_reviewer(prompt: str, system: str, json_mode: bool) -> str:
            payload = json.loads(prompt)
            return json.dumps(
                {
                    "review_id": payload["review_id"],
                    "checks": [
                        {
                            "requirement_id": "R1",
                            "verdict": "SUPPORTED",
                            "evidence_ids": ["E1"],
                            "reason": "Evidence E1 supports R1 with detailed explanation.",
                        }
                    ],
                }
            )

        reviewer = MockProvider(model="claude-rev", family="anthropic", responder=_verbose_reviewer)
        tiny_short = _TinyAnswerProvider(tokens=20)
        tiny_zero = _TinyAnswerProvider(tokens=0)
        test_reg = TrustedProviderRegistry()
        test_reg.register_provider(tiny_short, "openai")
        test_reg.register_provider(tiny_zero, "openai")
        test_reg.register_provider(reviewer, "anthropic")
        plugin = BRSCPPlugin(
            config=BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=False,
                enable_external_reviewer=True,
                require_review_on_l2=True,
            ),
            reviewer_provider=reviewer,
            provider_registry=test_reg,
        )

        # Case A: answer has 20 tokens -> ceiling = 10 -> reviewer uses far more -> BUDGET_EXCEEDED
        rt_short = L11Runtime(fast_provider=tiny_short, plugins=[plugin])
        res_short = rt_short.run(
            RunRequest(
                message="Check budget ceiling",
                risk_signals={**ALL_FALSE_SIGNALS, "money_or_pricing": True},
                requirements=[{"id": "R1", "text": "Budget check"}],
                evidence=[{"id": "E1", "text": "Evidence present"}],
            )
        )
        self.assertEqual(res_short.status, RunStatus.HELD)
        self.assertEqual(res_short.plugin_state["brscp_external_review"]["reason"], "BUDGET_EXCEEDED")

        # Case B: answer has 0 tokens (missing usage) -> USAGE_OR_TIME_UNKNOWN without calling reviewer
        calls_before = len(reviewer.calls)
        rt_zero = L11Runtime(fast_provider=tiny_zero, plugins=[plugin])
        res_zero = rt_zero.run(
            RunRequest(
                message="Check zero token usage",
                risk_signals={**ALL_FALSE_SIGNALS, "money_or_pricing": True},
                requirements=[{"id": "R1", "text": "Budget check"}],
                evidence=[{"id": "E1", "text": "Evidence present"}],
            )
        )
        self.assertEqual(res_zero.status, RunStatus.HELD)
        self.assertEqual(res_zero.plugin_state["brscp_external_review"]["reason"], "USAGE_OR_TIME_UNKNOWN")
        self.assertEqual(len(reviewer.calls), calls_before)

    def test_missing_self_judge_fails_closed_no_auto_pass_d08(self) -> None:
        """D-08: _default_evidence_judge is removed; missing self_judge must HOLD fail-closed."""
        plugin = BRSCPPlugin(
            config=BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=True,
                enable_external_reviewer=False,
                require_review_on_l2=False,
            ),
            self_judge=None,
        )
        self.assertFalse(hasattr(plugin, "_default_evidence_judge"))
        rt = L11Runtime(fast_provider=MockProvider(model="gpt-4o", family="openai"), plugins=[plugin])
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tf:
            tf.write(b"artifact")
            deliv_path = tf.name
        try:
            res = rt.run(
                RunRequest(
                    message="Deploy billing script",
                    risk_signals={**ALL_FALSE_SIGNALS, "money_or_pricing": True},
                    deliverables=[
                        {
                            "id": "D1",
                            "description": "script",
                            "validator_type": "file_exists",
                            "validator_args": {"path": deliv_path},
                        }
                    ],
                )
            )
            self.assertEqual(res.status, RunStatus.HELD)
            self.assertEqual(res.plugin_state["brscp_code_gates"]["failed_gate"], "G4G5")
            self.assertEqual(res.plugin_state["brscp_code_gates"]["reason"], "MISSING_SELF_JUDGE")
        finally:
            os.unlink(deliv_path)

    def test_l2_and_artifact_l1_empty_deliverables_fail_closed_while_l0_bypasses_d09(self) -> None:
        """D-09: L2 and artifact-bearing L1 without deliverables MUST HOLD; L0 with ledger may bypass."""
        with tempfile.TemporaryDirectory() as tmp:
            ledger = SICJSChainLedger(os.path.join(tmp, "d09_chain.jsonl"))
            plugin = BRSCPPlugin(
                config=BRSCPConfig(
                    enable_prompt_protocol=True,
                    enable_risk_extractor=False,
                    enable_code_gates=True,
                    enable_external_reviewer=False,
                    require_review_on_l2=False,
                ),
            )
            rt = L11Runtime(
                fast_provider=MockProvider(model="gpt-4o", family="openai"),
                chain_ledger=ledger,
                plugins=[plugin],
            )

            # L0 pure Q&A -> explicit bypass allowed
            res_l0 = rt.run(
                RunRequest(
                    message="Convert timestamp to RFC 3339",
                    task_id="LOS-QA-1",
                    risk_signals=ALL_FALSE_SIGNALS,
                )
            )
            self.assertEqual(res_l0.status, RunStatus.DELIVERED)
            self.assertEqual(res_l0.plugin_state["brscp_tier"], "L0")
            self.assertEqual(res_l0.plugin_state["brscp_code_gates"]["status"], "BYPASS_L0_NO_ARTIFACT")

            # L1 with writes_files=True and no deliverables -> HOLD fail-closed
            res_l1 = rt.run(
                RunRequest(
                    message="Write config file",
                    task_id="LOS-WR-1",
                    risk_signals={**ALL_FALSE_SIGNALS, "writes_files": True},
                )
            )
            self.assertEqual(res_l1.status, RunStatus.HELD)
            self.assertEqual(res_l1.plugin_state["brscp_tier"], "L1")
            self.assertEqual(res_l1.plugin_state["brscp_code_gates"]["status"], "BLOCKED_MISSING_GOVERNANCE_INPUTS")

            # L2 with no deliverables -> HOLD fail-closed
            res_l2 = rt.run(
                RunRequest(
                    message="Execute billing cutover",
                    task_id="LOS-BG-1",
                    risk_signals={**ALL_FALSE_SIGNALS, "money_or_pricing": True},
                )
            )
            self.assertEqual(res_l2.status, RunStatus.HELD)
            self.assertEqual(res_l2.plugin_state["brscp_tier"], "L2")
            self.assertEqual(res_l2.plugin_state["brscp_code_gates"]["status"], "BLOCKED_MISSING_GOVERNANCE_INPUTS")

    def test_high_water_tier_persists_across_runs_and_no_ledger_defaults_l2_d10(self) -> None:
        """D-10: High-water tier persists across run() via ledger; without ledger it always defaults to L2."""
        # Part A: Without chain_ledger -> ALL_FALSE signals still lock to L2!
        plugin_no_ledger = BRSCPPlugin(
            config=BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=False,
                enable_external_reviewer=False,
                require_review_on_l2=False,
            )
        )
        rt_no_ledger = L11Runtime(
            fast_provider=MockProvider(model="gpt-4o", family="openai"),
            chain_ledger=None,
            plugins=[plugin_no_ledger],
        )
        res_no_ledger = rt_no_ledger.run(
            RunRequest(
                message="Simple question without ledger",
                task_id="LOS-NL-1",
                risk_signals=ALL_FALSE_SIGNALS,
            )
        )
        self.assertEqual(res_no_ledger.plugin_state["brscp_tier"], "L2")
        self.assertTrue(
            any("chain_ledger=None" in r for r in res_no_ledger.plugin_state["brscp_tier_reasons"])
        )

        # Part B: With chain_ledger -> Run 1 at L2, Run 2 (same task_id, fresh runtime/plugin, ALL_FALSE) MUST stay L2!
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "highwater_chain.jsonl")

            rt1 = L11Runtime(
                fast_provider=MockProvider(model="gpt-4o", family="openai"),
                chain_ledger=SICJSChainLedger(log_path),
                plugins=[
                    BRSCPPlugin(
                        config=BRSCPConfig(
                            enable_prompt_protocol=True,
                            enable_code_gates=False,
                            enable_external_reviewer=False,
                            require_review_on_l2=False,
                        )
                    )
                ],
            )
            r1 = rt1.run(
                RunRequest(
                    message="Billing transfer step 1",
                    task_id="LOS-HW-1",
                    risk_signals={**ALL_FALSE_SIGNALS, "money_or_pricing": True},
                )
            )
            self.assertEqual(r1.plugin_state["brscp_tier"], "L2")

            # Fresh runtime + fresh plugin reading same ledger file
            rt2 = L11Runtime(
                fast_provider=MockProvider(model="gpt-4o", family="openai"),
                chain_ledger=SICJSChainLedger(log_path),
                plugins=[
                    BRSCPPlugin(
                        config=BRSCPConfig(
                            enable_prompt_protocol=True,
                            enable_code_gates=False,
                            enable_external_reviewer=False,
                            require_review_on_l2=False,
                        )
                    )
                ],
            )
            r2 = rt2.run(
                RunRequest(
                    message="What is 2 + 2?",
                    task_id="LOS-HW-1",
                    risk_signals=ALL_FALSE_SIGNALS,
                )
            )
            self.assertEqual(r2.plugin_state["brscp_tier"], "L2")
            self.assertTrue(
                any("拒絕降級" in r for r in r2.plugin_state["brscp_tier_reasons"])
            )

    def test_p1a_invalid_or_missing_task_id_locks_l2(self) -> None:
        """P1-a: Invalid-format or missing task_id with ledger attached must lock high-water tier to L2."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "p1a_chain.jsonl")
            ledger = SICJSChainLedger(log_path)

            def _rt() -> L11Runtime:
                return L11Runtime(
                    fast_provider=MockProvider(model="gpt-4o", family="openai"),
                    chain_ledger=ledger,
                    plugins=[
                        BRSCPPlugin(
                            config=BRSCPConfig(
                                enable_prompt_protocol=True,
                                enable_code_gates=False,
                                enable_external_reviewer=False,
                                require_review_on_l2=False,
                            )
                        )
                    ],
                )

            # Invalid format task_id ("billing-migration") -> L2 even on ALL_FALSE
            r_inv1 = _rt().run(RunRequest(message="step 1", task_id="billing-migration", risk_signals={**ALL_FALSE_SIGNALS, "money_or_pricing": True}))
            r_inv2 = _rt().run(RunRequest(message="step 2", task_id="billing-migration", risk_signals=ALL_FALSE_SIGNALS))
            self.assertEqual(r_inv1.plugin_state["brscp_tier"], "L2")
            self.assertEqual(r_inv2.plugin_state["brscp_tier"], "L2")

            # Missing task_id (None) -> L2 even on ALL_FALSE
            r_none = _rt().run(RunRequest(message="no task id", task_id=None, risk_signals=ALL_FALSE_SIGNALS))
            self.assertEqual(r_none.plugin_state["brscp_tier"], "L2")
            self.assertTrue(
                any("task_id 缺漏或不合" in r for r in r_none.plugin_state["brscp_tier_reasons"])
            )

    def test_p1b_request_metadata_cannot_override_fixed_review_budget(self) -> None:
        """P1-b: Caller req.metadata['use_fixed_review_budget']=True must be ignored when BRSCPConfig disables it."""
        from l11.models import ModelResponse
        from l11.providers import BaseProvider

        class _TinyAnswerProvider(BaseProvider):
            model = "gpt-4o-tiny-mock"
            family = "openai"
            is_simulated = True

            def generate(self, prompt: str, **kwargs) -> ModelResponse:
                return ModelResponse(text="Short.", model=self.model, family=self.family, prompt_tokens=16, completion_tokens=0)

        def _rev_fn(prompt: str, system: str, json_mode: bool) -> str:
            payload = json.loads(prompt)
            return json.dumps({
                "review_id": payload["review_id"],
                "checks": [{"requirement_id": "R1", "verdict": "SUPPORTED", "evidence_ids": ["E1"], "reason": "Supported by E1."}],
            })

        reviewer = MockProvider(model="claude-rev", family="anthropic", responder=_rev_fn)
        tiny_prov = _TinyAnswerProvider()
        test_reg = TrustedProviderRegistry()
        test_reg.register_provider(tiny_prov, "openai").register_provider(reviewer, "anthropic")
        plugin = BRSCPPlugin(
            config=BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=False,
                enable_external_reviewer=True,
                require_review_on_l2=True,
                use_fixed_review_budget=False,
            ),
            reviewer_provider=reviewer,
            provider_registry=test_reg,
        )
        rt = L11Runtime(fast_provider=tiny_prov, plugins=[plugin])
        res = rt.run(
            RunRequest(
                message="Attempt budget bypass via request metadata",
                risk_signals={**ALL_FALSE_SIGNALS, "money_or_pricing": True},
                requirements=[{"id": "R1", "text": "Budget check"}],
                evidence=[{"id": "E1", "text": "Evidence"}],
                metadata={"use_fixed_review_budget": True},
            )
        )
        self.assertEqual(res.status, RunStatus.HELD)
        self.assertEqual(res.plugin_state["brscp_external_review"]["reason"], "BUDGET_EXCEEDED")

    def test_p1c_disabled_prompt_protocol_defaults_missing_tier_to_l2_and_holds(self) -> None:
        """P1-c: When enable_prompt_protocol=False (brscp_tier absent), reviewer policy must default to L2 and HOLD."""
        with tempfile.TemporaryDirectory() as tmp:
            ledger = SICJSChainLedger(os.path.join(tmp, "p1c_chain.jsonl"))
            plugin = BRSCPPlugin(
                config=BRSCPConfig(
                    enable_prompt_protocol=False,
                    enable_code_gates=False,
                    enable_external_reviewer=False,
                    require_review_on_l2=True,
                )
            )
            rt = L11Runtime(
                fast_provider=MockProvider(model="gpt-4o", family="openai"),
                chain_ledger=ledger,
                plugins=[plugin],
            )
            res = rt.run(
                RunRequest(
                    message="Transfer money with prompt protocol disabled",
                    task_id="LOS-PP-1",
                    risk_signals={**ALL_FALSE_SIGNALS, "money_or_pricing": True},
                )
            )
            self.assertEqual(res.status, RunStatus.HELD)
            self.assertEqual(res.plugin_state["brscp_external_review"]["reason"], "HOLD_REQUIRED_REVIEW")

    def test_required_l2_review_disabled_holds_fail_closed(self) -> None:
        producer = MockProvider(model="gpt-4o", family="openai", static_response="Answer")
        plugin = BRSCPPlugin(
            config=BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=False,
                enable_external_reviewer=False,
                require_review_on_l2=True,
            ),
        )
        rt = L11Runtime(fast_provider=producer, plugins=[plugin])
        res = rt.run(
            RunRequest(
                message="Send payment wire",
                risk_signals={**ALL_FALSE_SIGNALS, "money_or_pricing": True},
            )
        )
        self.assertEqual(res.status, RunStatus.HELD)
        self.assertEqual(res.plugin_state["brscp_external_review"]["reason"], "HOLD_REQUIRED_REVIEW")

    def test_nonce_store_replay_protection_and_council_consensus(self) -> None:
        store = NonceStore(ttl_seconds=60.0)
        self.assertTrue(store.consume_if_unused("n-1"))
        self.assertFalse(store.consume_if_unused("n-1"))

        plugin = BRSCPPlugin()
        rec = plugin.reconcile_council_verdicts(
            [
                {
                    "agent_id": "gpt-structure",
                    "verdict": "COMPLETE",
                    "confidence": 0.9,
                    "reasoning": "All unit tests passed",
                    "evidence": [{"validator_type": "command_exit_zero", "passed": True}],
                },
                {
                    "agent_id": "claude-narrative",
                    "verdict": "COMPLETE",
                    "confidence": 0.85,
                    "reasoning": "Clear and accurate",
                    "evidence": [{"validator_type": "file_exists", "passed": True}],
                },
                {
                    "agent_id": "gemini-info",
                    "verdict": "CONTINUE",
                    "confidence": 0.6,
                    "reasoning": "Minor phrasing note",
                    "evidence": [],
                },
            ]
        )
        self.assertIn(rec["final_verdict"], ("COMPLETE", "CONTINUE", "ESCALATE"))
        self.assertEqual(len(rec["contributing_agents"]) + len(rec["dissenting_agents"]), 3)

    def test_d05_subtrack_inherits_parent_high_water_tier_d10(self) -> None:
        """Stage 甲 丁: Subtracks created under an L2 parent inherit L2 high-water tier even with ALL_FALSE signals."""
        all_false = {
            "irreversible_action": False,
            "external_effect": False,
            "money_or_pricing": False,
            "security_or_privacy": False,
            "writes_files": False,
            "production_path": False,
            "multi_party": False,
            "turn_ge_2": False,
            "prev_verdict_continue": False,
            "has_verifiable_artifact": False,
        }
        high_risk = {**all_false, "money_or_pricing": True, "irreversible_action": True}
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "subtrack_hw.jsonl")
            ledger = SICJSChainLedger(log_path)
            cfg = BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=False,
                enable_external_reviewer=False,
                require_review_on_l2=False,
            )
            rt = L11Runtime(
                fast_provider=MockProvider(model="gpt-4o", family="openai"),
                chain_ledger=ledger,
                plugins=[BRSCPPlugin(config=cfg)],
            )
            r1 = rt.run(RunRequest(message="transfer funds", task_id="LOS-HW-1", risk_signals=high_risk))
            self.assertEqual(r1.plugin_state.get("brscp_tier"), "L2")

            sub_req = rt.create_subtrack_request(
                "LOS-HW-1",
                "subtrack attempting downgrade with all_false",
                risk_signals=all_false,
            )
            r_sub = rt.run(sub_req)
            self.assertEqual(r_sub.plugin_state.get("brscp_tier"), "L2")
            self.assertEqual(r_sub.chain_receipt["packet"]["task"]["id"], "LOS-ST-1")
            ver = ledger.verify()
            self.assertTrue(ver["pass"], ver)
            self.assertEqual(ver["warnings"], [], ver)


if __name__ == "__main__":
    unittest.main()
