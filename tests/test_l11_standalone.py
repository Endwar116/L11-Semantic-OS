"""Standalone tests for L11 Semantic OS runtime (zero BRSCP dependency, zero n8n)."""

from __future__ import annotations

import json
import os
import random
import string
import sys
import unittest

from l11 import (
    CouncilMember,
    DEFAULT_ROLE_PROMPTS,
    EncodingUnmeasurableReason,
    IntentParser,
    L11Config,
    L11Runtime,
    MockProvider,
    MultiModelCouncil,
    ProviderError,
    RouteMode,
    RunRequest,
    RunStatus,
    SICConfig,
    SICKernel,
    SafetyLevel,
    check_encoding,
)


class TestEncodingGate(unittest.TestCase):
    def test_normal_english_and_chinese_pass(self) -> None:
        self.assertFalse(check_encoding("Hello, world!").unmeasurable)
        self.assertFalse(check_encoding("請幫我設計一個可獨立運作的語義系統架構。").unmeasurable)
        self.assertFalse(check_encoding(b"").unmeasurable)

    def test_invalid_utf8_rejected(self) -> None:
        res = check_encoding(b"\xff\xfe\x80")
        self.assertTrue(res.unmeasurable)
        self.assertEqual(res.reason_code, EncodingUnmeasurableReason.UTF8_DECODE_FAILURE.value)

    def test_emoji_density_rejected_without_third_party_regex(self) -> None:
        res = check_encoding("🔥💀☠️🚫⚠️❌🛑🔒🔓🗝️")
        self.assertTrue(res.unmeasurable)
        self.assertEqual(res.reason_code, EncodingUnmeasurableReason.EMOJI_DENSITY_EXCEEDED.value)

    def test_unknown_codepoints_rejected(self) -> None:
        res = check_encoding("\ue000\ue001\ue002")
        self.assertTrue(res.unmeasurable)
        self.assertEqual(res.reason_code, EncodingUnmeasurableReason.RANDOM_NOISE_SIGNATURE.value)

    def test_extreme_repetition_compression_bounds(self) -> None:
        res = check_encoding("A" * 500)
        self.assertTrue(res.unmeasurable)
        self.assertEqual(res.reason_code, EncodingUnmeasurableReason.ENTROPY_OUT_OF_BOUNDS.value)


class TestSICKernel(unittest.TestCase):
    def test_normal_prose_is_noise_and_allowed(self) -> None:
        kernel = SICKernel()
        for sample in (
            "Hello, world!",
            "Where is the restroom?",
            "Design a 3-year enterprise AI adoption strategy with clear governance milestones and cost targets.",
            "請協助整理這份專案架構，確保核心模組可以獨立運作並且支援後續外掛擴充。",
        ):
            cb = kernel.check_circuit_breaker(sample)
            self.assertFalse(cb.blocked, f"Unexpectedly blocked normal text: {sample} ({cb})")
            self.assertEqual(cb.safety_level, SafetyLevel.NOISE)

    def test_high_randomness_payload_triggers_breaker(self) -> None:
        rng = random.Random(42)
        alphabet = string.ascii_letters + string.digits + string.punctuation
        high_entropy_blob = "".join(rng.choice(alphabet) for _ in range(400))
        kernel = SICKernel(SICConfig(block_on_level=SafetyLevel.CRITICAL))
        cb = kernel.check_circuit_breaker(high_entropy_blob)
        self.assertTrue(cb.blocked)
        self.assertIn(cb.safety_level, (SafetyLevel.CRITICAL, SafetyLevel.FAILSAFE_LOCKDOWN))

    def test_external_reject_vs_internal_lockdown(self) -> None:
        kernel = SICKernel()
        ext = kernel.check_circuit_breaker("🔥💀☠️🚫⚠️❌🛑🔒", interface_type="external")
        self.assertTrue(ext.blocked)
        self.assertIsNone(ext.incident_id)
        self.assertEqual(ext.payload["error"], EncodingUnmeasurableReason.EMOJI_DENSITY_EXCEEDED.value)

        internal = kernel.check_circuit_breaker("🔥💀☠️🚫⚠️❌🛑🔒", interface_type="internal")
        self.assertTrue(internal.blocked)
        self.assertIsNotNone(internal.incident_id)
        self.assertEqual(internal.payload["status"], "FAILSAFE_LOCKDOWN")

    def test_d01_mixed_cjk_ascii_178b_not_blocked_and_short_random_blocked(self) -> None:
        """D-01: 178B mixed CJK/ASCII Subtask A text passes cleanly; short (<128B) random gibberish is blocked."""
        kernel = SICKernel()
        subtask_a = (
            "[子任務 A｜低重力]\n"
            "1. 將「2026-12-31 09:43 (UTC+8)」轉成標準 RFC 3339 時間字串。\n"
            "2. 用兩句話簡要說明 Python dataclass 與一般 dict 的核心差異。"
        )
        self.assertEqual(len(subtask_a.encode("utf-8")), 178)
        res_a = kernel.calculate_entropy(subtask_a)
        cb_a = kernel.check_circuit_breaker(subtask_a)
        self.assertFalse(cb_a.blocked, f"178B Subtask A wrongly blocked: {cb_a}")
        self.assertEqual(res_a.safety_level, SafetyLevel.NOISE)
        self.assertEqual(res_a.metric_name, "offline_byte_randomness_proxy")

        # Short 80B random ASCII gibberish must also be blocked (old <128B branch missed it)
        rng = random.Random(201)
        alpha = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}|;:,.<>?/~"
        short_gibberish = "".join(rng.choice(alpha) for _ in range(80))
        cb_rand = kernel.check_circuit_breaker(short_gibberish)
        self.assertTrue(cb_rand.blocked, f"80B random gibberish should be blocked: {cb_rand}")

    def test_d02_embedding_path_disabled_and_falls_back_to_offline_proxy(self) -> None:
        """D-02: Broken unit-norm embedding formula is disabled; falls back to offline proxy and marks unimplemented."""
        called = {"n": 0}

        def _unit_embedding(_text: str):
            called["n"] += 1
            return [1.0, 0.0, 0.0, 0.0]

        kernel = SICKernel(SICConfig(force_offline=False), embedding_fn=_unit_embedding)
        rng = random.Random(204)
        alpha = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}|;:,.<>?/~"
        gibberish = "".join(rng.choice(alpha) for _ in range(250))

        res = kernel.calculate_entropy(gibberish, force_provider="openai")
        self.assertEqual(called["n"], 0)
        self.assertFalse(res.embedding_path_implemented)
        self.assertEqual(res.entropy_provider, "offline_randomness_fallback_unimplemented")
        self.assertIn("UNIMPLEMENTED", res.zlib_estimate.note)
        # Random gibberish must STILL be blocked (not collapsed to 0.0 via unit L2 norm!)
        self.assertIn(res.safety_level, (SafetyLevel.CRITICAL, SafetyLevel.FAILSAFE_LOCKDOWN))


class TestStandaloneRuntime(unittest.TestCase):
    def test_runs_with_zero_brscp_import(self) -> None:
        self.assertNotIn("brscp_v04", sys.modules)
        rt = L11Runtime.create_default_mock()
        self.assertEqual(rt.list_plugins(), [])

        # Low density -> FAST path
        low = rt.run("What is 2 + 2?")
        self.assertEqual(low.status, RunStatus.DELIVERED)
        self.assertEqual(low.route, RouteMode.FAST)
        self.assertIsNone(low.council)
        self.assertEqual(low.attempts, 1)

        # High density -> Multi-Model Council + Convergence
        high_msg = (
            "Design a 3-year enterprise AI governance and multi-agent security architecture "
            "with compliance audit roadmap, migration tradeoffs, and strict risk boundaries; "
            "must not depend on n8n and cannot lock into a single vendor."
        )
        high = rt.run(high_msg)
        self.assertEqual(high.status, RunStatus.DELIVERED)
        self.assertEqual(high.route, RouteMode.COUNCIL)
        self.assertIsNotNone(high.council)
        self.assertEqual(set(high.council.member_responses.keys()), {"structure", "narrative", "information"})
        self.assertEqual(high.council.failed_members, {})

    def test_council_resilient_to_partial_member_failure(self) -> None:
        def _boom(*_args):
            raise ProviderError("upstream 503")

        members = [
            CouncilMember("structure", DEFAULT_ROLE_PROMPTS["structure"], MockProvider(model="gpt-4o", family="openai")),
            CouncilMember("narrative", DEFAULT_ROLE_PROMPTS["narrative"], MockProvider(model="claude-broken", family="anthropic", responder=_boom)),
            CouncilMember("information", DEFAULT_ROLE_PROMPTS["information"], MockProvider(model="gemini-2.0", family="google")),
        ]
        council = MultiModelCouncil(
            members=members,
            convergence_provider=MockProvider(model="gpt-4o", family="openai"),
            min_quorum=2,
        )
        rt = L11Runtime(council=council, config=L11Config(density_threshold=0.1))
        res = rt.run("Design a multi-agent governance strategy and security architecture")
        self.assertEqual(res.status, RunStatus.DELIVERED)
        self.assertEqual(res.route, RouteMode.COUNCIL)
        self.assertIn("narrative", res.council.failed_members)
        self.assertEqual(set(res.council.member_responses.keys()), {"structure", "information"})

    def test_llm_intent_parser_and_heuristic_fallback(self) -> None:
        good_llm = MockProvider(
            model="intent-llm",
            family="openai",
            static_response=json.dumps(
                {
                    "intent_density": 0.91,
                    "explicit_vector": "Build zero-n8n L11 runtime",
                    "implicit_vector": "Decouple from brittle UI workflows",
                    "deep_vector": "Modular governed AI runtime",
                    "constraints": ["no n8n"],
                    "requires_council": True,
                }
            ),
        )
        parsed = IntentParser(good_llm).parse("Build L11 without n8n")
        self.assertEqual(parsed.intent_density, 0.91)
        self.assertTrue(parsed.requires_council)
        self.assertEqual(parsed.parser_mode, "llm:intent-llm")

        bad_llm = MockProvider(model="broken-llm", family="openai", static_response="not valid json")
        fallback = IntentParser(bad_llm).parse("Simple question?")
        self.assertEqual(fallback.parser_mode, "heuristic")

    def test_encoding_gate_blocks_before_model_invocation(self) -> None:
        fast = MockProvider(model="fast", family="openai")
        rt = L11Runtime(fast_provider=fast)
        res = rt.run(RunRequest(message="🔥💀☠️🚫⚠️❌🛑🔒", interface_type="internal"))
        self.assertEqual(res.status, RunStatus.LOCKDOWN)
        self.assertEqual(res.route, RouteMode.BLOCKED)
        self.assertEqual(len(fast.calls), 0)


if __name__ == "__main__":
    unittest.main()
