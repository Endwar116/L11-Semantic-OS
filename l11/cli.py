"""Command-line interface for standalone L11 Semantic OS runtime.

Examples:
  python3 -m l11 run "Design a 3-year AI governance architecture" --mock --chain-log chain.jsonl
  python3 -m l11 run "Transfer $5000 to vendor" --mock --with-brscp --brscp-root ../BRSCP
  python3 -m l11 gate "Hello, world!"
  python3 -m l11 chain-verify chain.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import sicjs41_vendor as _sicjs
from .encoding_gate import check_encoding
from .models import RunRequest
from .runtime import L11Runtime
from .sic_kernel import SICKernel


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="l11",
        description="L11 Semantic OS pure-Python CLI (standalone or with pluggable BRSCP)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Run a prompt through the L11 pipeline")
    p_run.add_argument("message", help="User message to process")
    p_run.add_argument("--mock", action="store_true", help="Use offline mock providers")
    p_run.add_argument("--chain-log", help="Path to append a SIC-JS 4.1 JSONL chain entry")
    p_run.add_argument("--with-brscp", action="store_true", help="Attach BRSCP governance plugin")
    p_run.add_argument("--brscp-root", help="Path to BRSCP repository")
    p_run.add_argument("--tier", choices=["L0", "L1", "L2"], help="Optional explicit BRSCP tier override")
    p_run.add_argument("--interface", choices=["external", "internal"], default="external")

    p_gate = sub.add_parser("gate", help="Inspect Encoding Gate + SIC Kernel on text")
    p_gate.add_argument("text", help="Text to evaluate")
    p_gate.add_argument("--interface", choices=["external", "internal"], default="external")

    p_ver = sub.add_parser("chain-verify", help="Verify a SIC-JS 4.1 JSONL chain log")
    p_ver.add_argument("log", help="Path to SIC-JS 4.1 JSONL log file")

    args = parser.parse_args(argv)

    if args.cmd == "gate":
        enc = check_encoding(args.text)
        kernel = SICKernel()
        cb = kernel.check_circuit_breaker(args.text, interface_type=args.interface)
        print(
            json.dumps(
                {
                    "encoding": {
                        "unmeasurable": enc.unmeasurable,
                        "reason_code": enc.reason_code,
                        "details": enc.details,
                    },
                    "circuit_breaker": {
                        "blocked": cb.blocked,
                        "safety_level": cb.safety_level.value,
                        "entropy": cb.entropy if cb.entropy != float("inf") else "inf",
                        "reason": cb.reason,
                        "message": cb.message,
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 1 if cb.blocked else 0

    if args.cmd == "chain-verify":
        res = _sicjs.verify_log(args.log)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("pass") else 1

    if args.cmd == "run":
        if not args.mock:
            print(
                "Error: live providers require programmatic configuration with API keys "
                "(pass --mock for offline local run).",
                file=sys.stderr,
            )
            return 2

        runtime = L11Runtime.create_default_mock(chain_log_path=args.chain_log)
        if args.with_brscp:
            from .adapters.brscp import BRSCPConfig, BRSCPPlugin

            runtime.attach(
                BRSCPPlugin(
                    brscp_root=args.brscp_root,
                    config=BRSCPConfig(
                        enable_prompt_protocol=True,
                        enable_code_gates=True,
                        enable_external_reviewer=False,
                        require_review_on_l2=False,
                        enable_a2a_escalation=True,
                    ),
                )
            )

        req = RunRequest(
            message=args.message,
            interface_type=args.interface,
            user_tier_override=args.tier,
        )
        result = runtime.run(req)
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return 0 if result.status.value == "delivered" else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
