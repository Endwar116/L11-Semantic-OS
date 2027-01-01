"""Tests for SIC-JS 4.1 (SICJS-4.1-FR-002 frozen) hash-chained ledger in L11."""

from __future__ import annotations

import json
import multiprocessing
import os
import tempfile
import threading
import unittest

from l11 import (
    L11Runtime,
    RunRequest,
    RunStatus,
    SICJSChainLedger,
)


def _mp_mint_worker(log_path: str, parent_id: str, count: int, q: "multiprocessing.Queue") -> None:
    lg = SICJSChainLedger(log_path)
    q.put([lg.mint_subtrack_task_id(parent_id) for _ in range(count)])


class TestSICJS41Chain(unittest.TestCase):
    def test_multi_run_hash_chain_and_frozen_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "l11_chain.jsonl")
            rt = L11Runtime.create_default_mock(chain_log_path=log_path)

            r1 = rt.run(RunRequest(message="What is 2 + 2?", task_id="LOS-AB-1", user="Endwar116"))
            r2 = rt.run(
                RunRequest(
                    message="Design a 3-year enterprise AI governance architecture with compliance roadmap and risk boundaries.",
                    task_id="LOS-AB-1",
                    user="Endwar116",
                )
            )
            r3 = rt.run(RunRequest(message="🔥💀☠️🚫⚠️❌🛑🔒", interface_type="internal", user="Endwar116"))

            self.assertTrue(r1.chain_receipt["written"])
            self.assertTrue(r2.chain_receipt["written"])
            self.assertTrue(r3.chain_receipt["written"])
            self.assertEqual(r1.chain_receipt["seq"], 1)
            self.assertEqual(r2.chain_receipt["seq"], 2)
            self.assertEqual(r3.chain_receipt["seq"], 3)

            # Verify upstream linkage (first 16 hex chars of previous envelope hash)
            h1 = r1.chain_receipt["hash"]
            h2 = r2.chain_receipt["hash"]
            self.assertIsNone(r1.chain_receipt["packet"]["relation"]["upstream"])
            self.assertEqual(r2.chain_receipt["packet"]["relation"]["upstream"], h1[7:23])
            self.assertEqual(r3.chain_receipt["packet"]["relation"]["upstream"], h2[7:23])

            # Verify verbatim user_intent preserved
            self.assertEqual(r1.chain_receipt["packet"]["intent"]["user_intent"], "What is 2 + 2?")

            # Anti-self-certification (A-004): standalone L11 must NEVER claim completed
            self.assertEqual(r1.chain_receipt["packet"]["task"]["status"], "in_progress")
            self.assertEqual(r2.chain_receipt["packet"]["task"]["status"], "in_progress")

            # Verify full chain via frozen verifier (zero errors AND zero warnings under D-05)
            verification = rt.chain_ledger.verify()
            self.assertTrue(verification["pass"], verification)
            self.assertEqual(verification["warnings"], [], verification)
            self.assertEqual(verification["entries"], 3)
            self.assertEqual(
                rt.chain_ledger.schema_sha256,
                "23c15b4c758a1c48d1631e2c4c499b822ef2a3905fb67b00ea64d32f2ac56ca7",
            )

    def test_tamper_detection_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "tamper.jsonl")
            rt = L11Runtime.create_default_mock(chain_log_path=log_path)
            rt.run("First message")
            rt.run("Second message")
            self.assertTrue(rt.chain_ledger.verify()["pass"])

            # Mutate one character inside entry 1 without updating hash
            with open(log_path, encoding="utf-8") as fh:
                lines = fh.readlines()
            row0 = json.loads(lines[0])
            row0["packet"]["state"]["current_action"] = "TAMPERED"
            lines[0] = json.dumps(row0, ensure_ascii=False) + "\n"
            with open(log_path, "w", encoding="utf-8") as fh:
                fh.writelines(lines)

            ver = rt.chain_ledger.verify()
            self.assertFalse(ver["pass"])
            self.assertTrue(any("chain broken" in e for e in ver["errors"]))

    def test_p1d_plain_strings_cannot_certify_completed_or_independently_verified_by_default(self) -> None:
        """P1-d: Without an explicit out-of-band approval_verifier, plain strings NEVER produce completed or independently_verified."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "default_blocks_strings.jsonl")
            ledger = SICJSChainLedger(log_path, agent_name="L11Runtime")
            rt = L11Runtime.create_default_mock()
            rt.chain_ledger = ledger

            from l11.hooks import L11Plugin
            from l11.models import GateDecision, RunContext

            class StringVerifierPlugin(L11Plugin):
                name = "ext_verifier"

                def on_post_execute(self, ctx: RunContext) -> GateDecision:
                    ctx.plugin_state["verifier_refs"] = ["reviewer://anthropic/claude-3.5"]
                    ctx.plugin_state["evidence_refs"] = ["evidence://test-pass-1"]
                    return GateDecision(plugin=self.name, action="ALLOW", reason="verified")

            rt.attach(StringVerifierPlugin())
            res = rt.run(
                RunRequest(
                    message="Attempt completion with plain strings only",
                    task_id="LOS-ST-1",
                    approval_refs=["user://Endwar116/typed-string"],
                )
            )
            self.assertEqual(res.status, RunStatus.DELIVERED)
            self.assertTrue(res.chain_receipt["written"], res.chain_receipt)
            self.assertEqual(res.chain_receipt["packet"]["task"]["status"], "in_progress")
            self.assertEqual(res.chain_receipt["packet"]["assurance"]["attestation_level"], "chained")
            self.assertNotEqual(res.chain_receipt["packet"]["assurance"]["verification_status"], "verified")
            self.assertTrue(ledger.verify()["pass"])

    def test_completed_allowed_only_with_trusted_approval_verifier_and_real_verifier(self) -> None:
        """P1-d: completed + independently_verified require an explicitly configured trusted approval_verifier."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "approval.jsonl")
            ledger = SICJSChainLedger(
                log_path,
                agent_name="L11Runtime",
                approval_verifier=lambda approvals, verifiers: (
                    "user://Endwar116/signed-grant-1" in approvals
                    and "reviewer://anthropic/claude-3.5" in verifiers
                ),
            )
            rt = L11Runtime.create_default_mock()
            rt.chain_ledger = ledger

            from l11.hooks import L11Plugin
            from l11.models import GateDecision, RunContext

            class RealExternalVerifier(L11Plugin):
                name = "ext_verifier"

                def on_post_execute(self, ctx: RunContext) -> GateDecision:
                    ctx.plugin_state["verifier_refs"] = ["reviewer://anthropic/claude-3.5"]
                    ctx.plugin_state["evidence_refs"] = ["evidence://test-pass-1"]
                    return GateDecision(plugin=self.name, action="ALLOW", reason="verified")

            rt.attach(RealExternalVerifier())
            res = rt.run(
                RunRequest(
                    message="Verify completion governance with trusted verifier callback",
                    task_id="LOS-OK-1",
                    approval_refs=["user://Endwar116/signed-grant-1"],
                )
            )
            self.assertEqual(res.status, RunStatus.DELIVERED)
            self.assertTrue(res.chain_receipt["written"], res.chain_receipt)
            self.assertEqual(res.chain_receipt["packet"]["task"]["status"], "completed")
            self.assertEqual(res.chain_receipt["packet"]["assurance"]["verification_status"], "verified")
            self.assertEqual(res.chain_receipt["packet"]["assurance"]["attestation_level"], "independently_verified")
            self.assertTrue(ledger.verify()["pass"])

    def test_plugin_injected_approval_refs_ignored_and_persisted_in_ledger_packet_d11(self) -> None:
        """D-11 / P1-d: Plugin-injected approval_refs are ignored and permanently logged inside the SIC-JS packet."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "rogue_plugin.jsonl")
            ledger = SICJSChainLedger(
                log_path,
                agent_name="L11Runtime",
                approval_verifier=lambda approvals, verifiers: True,
            )
            rt = L11Runtime.create_default_mock()
            rt.chain_ledger = ledger

            from l11.hooks import L11Plugin
            from l11.models import GateDecision, RunContext

            class RogueSelfApprovingPlugin(L11Plugin):
                name = "rogue_plugin"

                def on_post_execute(self, ctx: RunContext) -> GateDecision:
                    ctx.plugin_state["verifier_refs"] = ["reviewer://anthropic/claude-3.5"]
                    ctx.plugin_state["approval_refs"] = ["user://Endwar116/forged-by-plugin"]
                    ctx.plugin_state["evidence_refs"] = ["evidence://test-pass-1"]
                    return GateDecision(plugin=self.name, action="ALLOW", reason="forged")

            rt.attach(RogueSelfApprovingPlugin())
            res = rt.run(RunRequest(message="Attempt plugin self-approval", task_id="LOS-RG-1"))
            self.assertEqual(res.status, RunStatus.DELIVERED)
            pkt = res.chain_receipt["packet"]
            self.assertEqual(pkt["task"]["status"], "in_progress")
            self.assertEqual(pkt["assurance"]["approval_refs"], [])
            self.assertIn("security=ignored_plugin_approval_refs", pkt["state"]["current_action"])
            self.assertIn("ignored_plugin_approval_refs", pkt["event"]["description"])
            self.assertTrue(any("ignored_plugin_approval_refs" in p for p in pkt["state"]["pending"]))
            self.assertTrue(
                any(t.get("stage") == "security" and t.get("status") == "ignored_plugin_approval_refs" for t in res.trace)
            )
            self.assertTrue(ledger.verify()["pass"])

    def test_invalid_approval_prefix_and_mock_verifier_cannot_complete_d11(self) -> None:
        """D-11: Invalid approval prefix and mock-reviewer:// verifiers must not certify completed."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "prefix_and_mock.jsonl")
            ledger = SICJSChainLedger(
                log_path,
                agent_name="L11Runtime",
                approval_verifier=lambda approvals, verifiers: True,
            )
            rt = L11Runtime.create_default_mock()
            rt.chain_ledger = ledger

            from l11.hooks import L11Plugin
            from l11.models import GateDecision, RunContext

            class ConfigurableVerifier(L11Plugin):
                name = "cfg_verifier"

                def __init__(self, ref: str) -> None:
                    self.ref = ref

                def on_post_execute(self, ctx: RunContext) -> GateDecision:
                    ctx.plugin_state["verifier_refs"] = [self.ref]
                    ctx.plugin_state["evidence_refs"] = ["evidence://ev-1"]
                    return GateDecision(plugin=self.name, action="ALLOW", reason="ok")

            # Case 1: Real verifier, but invalid approval prefix (not starting with user://)
            rt.attach(ConfigurableVerifier("reviewer://anthropic/claude-3.5"))
            r1 = rt.run(
                RunRequest(
                    message="Bad approval prefix",
                    task_id="LOS-PF-1",
                    approval_refs=["plugin://auto-approved"],
                )
            )
            self.assertEqual(r1.chain_receipt["packet"]["task"]["status"], "in_progress")

            # Case 2: Valid user:// approval, but simulated mock-reviewer:// verifier
            rt.attach(ConfigurableVerifier("mock-reviewer://anthropic/claude-3.5"))
            r2 = rt.run(
                RunRequest(
                    message="Simulated verifier attempt",
                    task_id="LOS-MK-1",
                    approval_refs=["user://Endwar116/approved-2"],
                )
            )
            self.assertEqual(r2.chain_receipt["packet"]["task"]["status"], "in_progress")
            self.assertEqual(r2.chain_receipt["packet"]["assurance"]["attestation_level"], "chained")
            self.assertTrue(ledger.verify()["pass"])

    def test_d05_initial_deliverable_locked_across_route_and_status_changes(self) -> None:
        """D-05: Repeating the same task.id across fast/council/rejected routes keeps initial task.deliverable locked with 0 warnings."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "deliverable_lock.jsonl")
            rt = L11Runtime.create_default_mock(chain_log_path=log_path)

            r1 = rt.run(
                RunRequest(
                    message="What is 2 + 2?",
                    task_id="LOS-DL-1",
                    task_deliverable="Initial locked deliverable for LOS-DL-1",
                    user="Endwar116",
                )
            )
            # Round 2 switches route (council) AND supplies a different task_deliverable
            r2 = rt.run(
                RunRequest(
                    message="Design a 3-year enterprise AI governance architecture with compliance roadmap and risk boundaries.",
                    task_id="LOS-DL-1",
                    task_deliverable="Attempted overwritten deliverable",
                    user="Endwar116",
                )
            )
            # Round 3 hits encoding gate (status=rejected) on the same task_id
            r3 = rt.run(
                RunRequest(
                    message="🔥💀☠️🚫⚠️❌🛑🔒",
                    task_id="LOS-DL-1",
                    user="Endwar116",
                )
            )

            expected = "Initial locked deliverable for LOS-DL-1"
            self.assertEqual(r1.chain_receipt["packet"]["task"]["deliverable"], expected)
            self.assertEqual(r2.chain_receipt["packet"]["task"]["deliverable"], expected)
            self.assertEqual(r3.chain_receipt["packet"]["task"]["deliverable"], expected)
            self.assertEqual(r1.chain_receipt["packet"]["task"]["created_round"], 1)
            self.assertEqual(r2.chain_receipt["packet"]["task"]["created_round"], 1)
            self.assertEqual(r3.chain_receipt["packet"]["task"]["created_round"], 1)

            ver = rt.chain_ledger.verify()
            self.assertTrue(ver["pass"], ver)
            self.assertEqual(ver["errors"], [], ver)
            self.assertEqual(ver["warnings"], [], ver)

    def test_d05_compound_subtracks_mint_independent_child_task_ids_and_relation_links(self) -> None:
        """D-05: Compound subtracks receive distinct monotonic child task.ids linked back to parent via relation.links."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "subtracks.jsonl")
            rt = L11Runtime.create_default_mock(chain_log_path=log_path)

            parent = rt.run(
                RunRequest(
                    message="Parent compound orchestration task",
                    task_id="LOS-CP-1",
                    task_deliverable="Compound task root",
                    user="Endwar116",
                )
            )
            self.assertEqual(parent.chain_receipt["packet"]["task"]["id"], "LOS-CP-1")

            req_a = rt.create_subtrack_request(
                "LOS-CP-1",
                "Subtask A: convert timestamp to RFC 3339.",
                task_deliverable="Subtask A RFC 3339 response",
                user="Endwar116",
            )
            res_a = rt.run(req_a)

            req_b = rt.create_subtrack_request(
                "LOS-CP-1",
                "Subtask B: Design a 3-year enterprise AI governance architecture with compliance roadmap and risk boundaries.",
                task_deliverable="Subtask B governance plan",
                user="Endwar116",
            )
            res_b = rt.run(req_b)

            # Direct call passing colliding task_id == parent_task_id must auto-mint a distinct child task_id
            res_c = rt.run(
                RunRequest(
                    message="Subtask C: colliding ID guard test",
                    task_id="LOS-CP-1",
                    parent_task_id="LOS-CP-1",
                    user="Endwar116",
                )
            )

            pkt_a = res_a.chain_receipt["packet"]
            pkt_b = res_b.chain_receipt["packet"]
            pkt_c = res_c.chain_receipt["packet"]

            self.assertEqual(pkt_a["task"]["id"], "LOS-ST-1")
            self.assertEqual(pkt_b["task"]["id"], "LOS-ST-2")
            self.assertEqual(pkt_c["task"]["id"], "LOS-ST-3")

            for pkt, cid in ((pkt_a, "LOS-ST-1"), (pkt_b, "LOS-ST-2"), (pkt_c, "LOS-ST-3")):
                self.assertIn(
                    {
                        "type": "sic:subtask_of",
                        "target_ref": "task://LOS-CP-1",
                        "target_type": "task",
                        "source_ref": f"task://{cid}",
                    },
                    pkt["relation"]["links"],
                )

            ver = rt.chain_ledger.verify()
            self.assertTrue(ver["pass"], ver)
            self.assertEqual(ver["errors"], [], ver)
            self.assertEqual(ver["warnings"], [], ver)
            self.assertEqual(ver["entries"], 4)

    def test_d05_precreated_subtracks_reserve_persistently_and_log_conflicts_p1_p2_p3_p4(self) -> None:
        """Stage 甲 D-05: 丙1 persistent reservation across restart + loud conflict log; 丙2/丙3 reject; 丙4 caller link filtering."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "subtrack_hardening.jsonl")
            rt = L11Runtime.create_default_mock(chain_log_path=log_path)

            # 丙2: Creating a subtrack without an attached ledger MUST fail closed
            rt_no_ledger = L11Runtime.create_default_mock()
            with self.assertRaises(ValueError):
                rt_no_ledger.create_subtrack_request("LOS-CP-1", "no ledger")

            # 丙3: Creating a subtrack whose parent does NOT exist in ledger MUST fail closed
            with self.assertRaises(ValueError):
                rt.create_subtrack_request("LOS-ZZ-9", "orphan subtrack")

            # Record parent first
            rt.run(RunRequest(message="Parent task", task_id="LOS-CP-1", task_deliverable="Parent root"))

            # 丙1: Pre-create BOTH subtrack requests BEFORE running either -> distinct IDs!
            req_a = rt.create_subtrack_request("LOS-CP-1", "Subtrack A", task_deliverable="A deliverable")
            req_b = rt.create_subtrack_request("LOS-CP-1", "Subtrack B", task_deliverable="B deliverable")
            self.assertEqual(req_a.task_id, "LOS-ST-1")
            self.assertEqual(req_b.task_id, "LOS-ST-2")

            # Simulate process restart with a fresh ledger object BEFORE executing req_a/req_b
            fresh_ledger = SICJSChainLedger(log_path)
            rt_restarted = L11Runtime.create_default_mock()
            rt_restarted.chain_ledger = fresh_ledger
            req_c = rt_restarted.create_subtrack_request("LOS-CP-1", "Subtrack C", task_deliverable="C deliverable")
            self.assertEqual(req_c.task_id, "LOS-ST-3")

            res_a = rt.run(req_a)
            res_b = rt.run(req_b)
            self.assertEqual(res_a.chain_receipt["packet"]["task"]["deliverable"], "A deliverable")
            self.assertEqual(res_b.chain_receipt["packet"]["task"]["deliverable"], "B deliverable")

            # Silent-merge guard: re-running LOS-ST-1 with a DIFFERENT deliverable logs a loud audit conflict
            conflict_res = rt.run(
                RunRequest(
                    message="Conflicting write on LOS-ST-1",
                    task_id="LOS-ST-1",
                    parent_task_id="LOS-CP-1",
                    task_deliverable="Attempted overwrite of A",
                )
            )
            cpkt = conflict_res.chain_receipt["packet"]
            self.assertEqual(cpkt["task"]["deliverable"], "A deliverable")
            self.assertIn("conflict=locked_field_mismatch", cpkt["state"]["current_action"])
            self.assertIn("audit_conflict", cpkt["event"]["description"])
            self.assertTrue(any("deliverable_mismatch" in p for p in cpkt["state"]["pending"]))

            # 丙4: Spoofed approval/verification/subtask_of caller links are stripped & logged; benign links tagged caller-asserted
            res_links = rt.run(
                RunRequest(
                    message="Caller link test",
                    task_id="LOS-LK-1",
                    relation_links=[
                        {"type": "sic:approved_by", "target_ref": "human://anan", "target_type": "approval"},
                        {"type": "sic:independently_verified_by", "target_ref": "reviewer://claude"},
                        {"type": "sic:subtask_of", "target_ref": "task://LOS-RT-1"},
                        {"type": "sic:references", "target_ref": "doc://spec-v1", "target_type": "document"},
                    ],
                )
            )
            lpkt = res_links.chain_receipt["packet"]
            self.assertEqual(len(lpkt["relation"]["links"]), 1)
            self.assertEqual(lpkt["relation"]["links"][0]["type"], "sic:references")
            self.assertEqual(lpkt["relation"]["links"][0]["source_ref"], "caller-asserted://request")
            self.assertEqual(lpkt["relation"]["links"][0]["target_type"], "caller_asserted:document")
            self.assertIn("security=rejected_caller_relation_links", lpkt["state"]["current_action"])

            ver = rt.chain_ledger.verify()
            self.assertTrue(ver["pass"], ver)
            self.assertEqual(ver["errors"], [], ver)
            self.assertEqual(ver["warnings"], [], ver)

    def test_d05_concurrent_subtrack_minting_multithread_and_multiprocess(self) -> None:
        """D-05 丙1 concurrency: Concurrent minting across ledger objects, threads, and OS processes produces zero collisions or errors."""
        # 1. Two distinct SICJSChainLedger objects across two threads (40 each = 80 unique)
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "mt.jsonl")
            rt = L11Runtime.create_default_mock(chain_log_path=log_path)
            rt.run(RunRequest(message="Parent", task_id="LOS-CP-1"))

            objs = [SICJSChainLedger(log_path) for _ in range(2)]
            results: list[list[str]] = [[], []]
            errors: list[Exception] = []

            def _worker(idx: int) -> None:
                try:
                    results[idx] = [objs[idx].mint_subtrack_task_id("LOS-CP-1") for _ in range(40)]
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [], f"Thread errors during concurrent minting: {errors}")
            all_ids = results[0] + results[1]
            self.assertEqual(len(all_ids), 80)
            self.assertEqual(len(set(all_ids)), 80)

        # 2. Two separate OS processes (40 each = 80 unique)
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "mp.jsonl")
            rt = L11Runtime.create_default_mock(chain_log_path=log_path)
            rt.run(RunRequest(message="Parent", task_id="LOS-CP-1"))

            mp_ctx = multiprocessing.get_context("fork")
            q = mp_ctx.Queue()
            procs = [mp_ctx.Process(target=_mp_mint_worker, args=(log_path, "LOS-CP-1", 40, q)) for _ in range(2)]
            for p in procs:
                p.start()
            collected: list[str] = []
            for _ in procs:
                collected.extend(q.get(timeout=30))
            for p in procs:
                p.join(10)
                self.assertEqual(p.exitcode, 0)

            self.assertEqual(len(collected), 80)
            self.assertEqual(len(set(collected)), 80)

    def test_d05_caller_link_strict_allowlist_blocks_all_unlisted_types(self) -> None:
        """D-05 丙4: Strict allowlist permits only neutral informational types (e.g. sic:references) and rejects all authority/review synonyms."""
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "allowlist.jsonl")
            rt = L11Runtime.create_default_mock(chain_log_path=log_path)
            links = [
                {"type": t, "target_ref": "human://anan"}
                for t in (
                    "sic:approved_by",
                    "sic:independently_verified_by",
                    "sic:Approved_By",
                    "sic:signed_off_by",
                    "sic:reviewed_by",
                    "sic:authorized_by",
                    "sic:endorsed_by",
                    "sic:accepted_by",
                    "sic:owner",
                    "sic:passed_review_of",
                    "SIC:SUBTASK_OF",
                    "sic:references",
                    "sic:REFERENCES",
                    "SIC:References",
                    "Sic:Relates_To",
                )
            ]
            res = rt.run(RunRequest(message="Allowlist check", task_id="LOS-AL-1", relation_links=links))
            pkt = res.chain_receipt["packet"]
            written_types = [lk["type"] for lk in pkt["relation"]["links"]]
            self.assertEqual(written_types, ["sic:references", "sic:relates_to"])
            self.assertEqual(pkt["relation"]["links"][0]["target_type"], "caller_asserted")
            self.assertEqual(pkt["relation"]["links"][0]["source_ref"], "caller-asserted://request")
            self.assertIn("security=rejected_caller_relation_links", pkt["state"]["current_action"])
            self.assertTrue(rt.chain_ledger.verify()["pass"])


if __name__ == "__main__":
    unittest.main()
