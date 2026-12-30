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
        plugin = BRSCPPlugin(
            config=BRSCPConfig(
                enable_prompt_protocol=True,
                enable_code_gates=True,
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
            self.assertIn("reviewer://anthropic/claude-3.5-sonnet", res.plugin_state["verifier_refs"])

            # Chain recorded external verifier (still in_progress because no human approval_ref yet)
            self.assertTrue(res.chain_receipt["written"])
            self.assertEqual(res.chain_receipt["packet"]["task"]["status"], "in_progress")
            self.assertIn(
                "reviewer://anthropic/claude-3.5-sonnet",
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


if __name__ == "__main__":
    unittest.main()
