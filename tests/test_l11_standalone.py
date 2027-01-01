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

    def test_high_randomness_payload_triggers_breaker_when_enabled_and_warns_by_default(self) -> None:
        rng = random.Random(42)
        alphabet = string.ascii_letters + string.digits + string.punctuation
        high_entropy_blob = "".join(rng.choice(alphabet) for _ in range(400))

        # Default: warn-only (does not block offline randomness unless operator opts in)
        default_kernel = SICKernel()
        cb_warn = default_kernel.check_circuit_breaker(high_entropy_blob)
        self.assertFalse(cb_warn.blocked)
        self.assertIn("WARN_ONLY", cb_warn.reason)
        self.assertIn(cb_warn.safety_level, (SafetyLevel.CRITICAL, SafetyLevel.FAILSAFE_LOCKDOWN))

        # Opt-in blocking enabled by operator
        strict_kernel = SICKernel(SICConfig(block_on_level=SafetyLevel.CRITICAL, block_on_offline_randomness=True))
        cb = strict_kernel.check_circuit_breaker(high_entropy_blob)
        self.assertTrue(cb.blocked)
        self.assertIn(cb.safety_level, (SafetyLevel.CRITICAL, SafetyLevel.FAILSAFE_LOCKDOWN))

    def test_external_reject_vs_internal_lockdown(self) -> None:
        # Encoding gate ALWAYS blocks even when block_on_offline_randomness=False
        kernel = SICKernel()
        ext = kernel.check_circuit_breaker("🔥💀☠️🚫⚠️❌🛑🔒", interface_type="external")
        self.assertTrue(ext.blocked)
        self.assertIsNone(ext.incident_id)
        self.assertEqual(ext.payload["error"], EncodingUnmeasurableReason.EMOJI_DENSITY_EXCEEDED.value)

        internal = kernel.check_circuit_breaker("🔥💀☠️🚫⚠️❌🛑🔒", interface_type="internal")
        self.assertTrue(internal.blocked)
        self.assertIsNotNone(internal.incident_id)
        self.assertEqual(internal.payload["status"], "FAILSAFE_LOCKDOWN")

    def test_d01_mixed_cjk_ascii_178b_not_blocked_and_opaque_blobs_flagged(self) -> None:
        """D-01: 178B mixed CJK/ASCII Subtask A passes with margin; base64/key blobs warn by default and block on opt-in."""
        import base64

        default_kernel = SICKernel()
        strict_kernel = SICKernel(SICConfig(block_on_offline_randomness=True))
        subtask_a = (
            "[子任務 A｜低重力]\n"
            "1. 將「2026-12-31 09:43 (UTC+8)」轉成標準 RFC 3339 時間字串。\n"
            "2. 用兩句話簡要說明 Python dataclass 與一般 dict 的核心差異。"
        )
        self.assertEqual(len(subtask_a.encode("utf-8")), 178)
        res_a = default_kernel.calculate_entropy(subtask_a)
        cb_a = strict_kernel.check_circuit_breaker(subtask_a)
        self.assertFalse(cb_a.blocked, f"178B Subtask A wrongly blocked: {cb_a}")
        self.assertLessEqual(res_a.entropy, 0.45)
        self.assertEqual(res_a.safety_level, SafetyLevel.NOISE)
        self.assertEqual(res_a.metric_name, "offline_byte_randomness_proxy")

        rng = random.Random(201)
        b64_80 = base64.b64encode(bytes(rng.getrandbits(8) for _ in range(60))).decode()
        b64_400 = base64.b64encode(bytes(rng.getrandbits(8) for _ in range(300))).decode()
        api_key = "sk-live-9K3mP7xQ2vR8nL4wT6yB1cD5fG0hJ8kM2nP4qR6sT9uV3wX7yZ1aB5cD8eF2gH"
        for label, blob in (
            ("b64_80", b64_80),
            ("b64_400", b64_400),
            ("b64_slash", "/" + b64_400),
            ("api_key", api_key),
        ):
            cb_def = default_kernel.check_circuit_breaker(blob)
            self.assertFalse(cb_def.blocked, f"{label} should warn-only by default: {cb_def}")
            self.assertIn("WARN_ONLY", cb_def.reason)
            cb_strict = strict_kernel.check_circuit_breaker(blob)
            self.assertTrue(cb_strict.blocked, f"{label} should block when opted in: {cb_strict}")

    def test_d01_multilingual_and_structured_text_headroom(self) -> None:
        """D-01: Multilingual prose + structured technical inputs (UUIDs, filenames, identifiers, shell, LaTeX) <= 0.45; JWT/SSH help messages never blocked by default."""
        strict_kernel = SICKernel(SICConfig(block_on_offline_randomness=True))
        default_kernel = SICKernel()
        natural_and_structured = {
            "japanese": "本番環境の課金データベースを移行する計画を立ててください。データの整合性をどのように守るか、切り替え前の安全確認、失敗した場合のロールバック範囲を説明してください。",
            "korean": "운영 환경의 결제 데이터베이스를 이전하는 계획을 세워 주세요. 데이터 무결성을 어떻게 보호할지, 전환 전 안전 점검과 실패 시 롤백 범위를 설명해 주세요.",
            "russian": "Пожалуйста, подготовьте план миграции производственной базы данных биллинга. Объясните, как защищается целостность данных и где проходит граница отката.",
            "arabic": "يرجى إعداد خطة ترحيل لقاعدة بيانات الفوترة في بيئة الإنتاج. اشرح كيف تتم حماية سلامة البيانات وما هي الفحوصات التي تسبق التبديل.",
            "thai": "กรุณาจัดทำแผนการย้ายฐานข้อมูลการเรียกเก็บเงินในสภาพแวดล้อมการผลิต อธิบายวิธีการปกป้องความสมบูรณ์ของข้อมูลและการตรวจสอบความปลอดภัยก่อนสลับระบบ",
            "french": "Veuillez préparer un plan de migration de la base de données de facturation en production. Expliquez comment l'intégrité des données est protégée.",
            "german": "Bitte erstellen Sie einen Migrationsplan für die Produktionsdatenbank der Abrechnung. Erklären Sie die Sicherheitsprüfungen vor der Umschaltung.",
            "spanish": "Por favor, elabore un plan de migración para la base de datos de facturación en producción y explique las verificaciones previas al cambio.",
            "emoji_chat": "今天好累😮‍💨😮‍💨 但是專案終於過了🎉🎉🎉 晚上去吃火鍋🍲 你要來嗎🙋‍♀️ 我訂七點👍",
            "json_cfg": '{"schema":"imcc-relay-board/1","threads":[{"id":"T001","last_seq":4,"waiting_on":"德德","updated_at":"2027-01-01T10:38:00+08:00"}]}',
            "url_query": "請幫我看這個頁面為什麼打不開：https://example.com/api/v2/orders?customerId=A9f3K2&from=2026-12-01T00%3A00%3A00Z&to=2026-12-31&token=eyJhbGciOiJIUzI1NiJ9&page=3 謝謝",
            "uuids": "這幾筆訂單查不到：\n550e8400-e29b-41d4-a716-446655440000\n6ba7b810-9dad-11d1-80b4-00c04fd430c8\nf47ac10b-58cc-4372-a567-0e02b2c3d479\n9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d\n1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed",
            "filenames": "請核對這些檔案：\n2027-01-01_phase2_split_eval_output.txt\n2027-01-01_phase3_d01_d05_eval_output.txt\n2027-01-01_dede_phase3_probe_output.txt",
            "test_identifiers": "test_p1a_invalid_or_missing_task_id_locks_l2 (tests.test_brscp_integration.TestBRSCPAttachDetach) ... ok\ntest_high_water_tier_persists_across_runs_and_no_ledger_defaults_l2_d10 ... ok",
            "shell_pipeline": r"""這行為什麼不會動？ grep -E '^[A-Z]+-[A-Z]{1,2}-[1-9][0-9]{0,2}$' ids.txt | awk -F'-' '{print $NF}' | sort -n | tail -1 && sed -i 's/\bL[012]\b/L2/g' *.md""",
            "latex": r"請檢查推導：$$S^\star=-\sum_{i=1}^{N}p_i\log_2 p_i,\quad \hat{\theta}_{MLE}=\arg\max_{\theta}\prod_{i}f(x_i\mid\theta)$$ 其中 $p_i=\frac{n_i}{\sum_j n_j}$。",
            "hash_table": (
                "證據檔雜湊如下：\n"
                "evidence/file_0.txt a34845faf17d99e7419617192905c351dde70de2a1d7a930702b50338741ba46\n"
                "evidence/file_1.txt bb1a94faddabc14ebde4e5e872554d0d98db79a8ffa48450eca24d2d1b1b3d07\n"
                "請逐一核對後回覆。"
            ),
        }
        for label, sample in natural_and_structured.items():
            cb = strict_kernel.check_circuit_breaker(sample)
            self.assertFalse(cb.blocked, f"{label} unexpectedly blocked: {cb}")
            self.assertLessEqual(
                cb.entropy,
                0.45,
                f"{label} violated >= 0.15 headroom below 0.60 (got {cb.entropy:.4f})",
            )

        # User help messages embedding a JWT or SSH key are NEVER blocked under default warn-only mode
        jwt_help = "我的登入一直失敗，權杖是 eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFuYW4iLCJpYXQiOjE1MTYyMzkwMjIsInJvbGUiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c 可以幫我看哪裡錯嗎？"
        self.assertFalse(default_kernel.check_circuit_breaker(jwt_help).blocked)

    def test_d01_documented_known_limitations(self) -> None:
        """D-01 known limitations: single-class/non-ASCII/chunked gibberish are intentionally out of scope."""
        kernel = SICKernel(SICConfig(block_on_offline_randomness=True))
        rng = random.Random(7)
        all_lower = "".join(rng.choice(string.ascii_lowercase) for _ in range(400))
        spaced_20 = " ".join(
            "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(20))
            for _ in range(20)
        )
        random_hanzi = "".join(chr(rng.randint(0x4E00, 0x9FFF)) for _ in range(150))

        for label, sample in (
            ("all_lowercase_ascii", all_lower),
            ("space_chunked_20", spaced_20),
            ("random_hanzi", random_hanzi),
        ):
            cb = kernel.check_circuit_breaker(sample)
            self.assertFalse(
                cb.blocked,
                f"Known limitation {label} should remain out-of-scope (no ad-hoc special cases): {cb}",
            )

    def test_d02_embedding_path_disabled_and_falls_back_to_offline_proxy(self) -> None:
        """D-02: Broken unit-norm embedding formula is disabled; falls back to offline proxy and marks unimplemented."""
        import base64

        called = {"n": 0}

        def _unit_embedding(_text: str):
            called["n"] += 1
            return [1.0, 0.0, 0.0, 0.0]

        kernel = SICKernel(SICConfig(force_offline=False), embedding_fn=_unit_embedding)
        rng = random.Random(204)
        gibberish = base64.b64encode(bytes(rng.getrandbits(8) for _ in range(300))).decode()

        res = kernel.calculate_entropy(gibberish, force_provider="openai")
        self.assertEqual(called["n"], 0)
        self.assertFalse(res.embedding_path_implemented)
        self.assertEqual(res.entropy_provider, "offline_randomness_fallback_unimplemented")
        self.assertIn("UNIMPLEMENTED", res.zlib_estimate.note)
        # In-scope opaque base64 blob must STILL reach CRITICAL (not collapsed to 0.0 via unit L2 norm!)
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
