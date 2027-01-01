"""Pluggable lifecycle hook interface for L11 Semantic OS.

This interface is what allows L11 to run 100% standalone AND cleanly attach or
detach governance / verification systems such as BRSCP without coupling L11's
core runtime to any external repository.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from .models import GateDecision, RunContext


class L11Plugin:
    """Base class for attachable L11 runtime plugins."""

    name: str = "unnamed_plugin"

    def on_pre_route(self, ctx: RunContext) -> Optional[GateDecision]:
        """Run after Intent Extraction and before Gravity Gate / Execution.

        May inspect `ctx.request` and `ctx.intent`, record risk metadata in
        `ctx.plugin_state`, or block/escalate early by returning a GateDecision
        whose action is not "ALLOW".
        """
        return None

    def on_build_prompt(self, ctx: RunContext, prompt: str) -> str:
        """Transform or append protocol text to the prompt right before inference."""
        return prompt

    def on_post_execute(self, ctx: RunContext) -> Optional[GateDecision]:
        """Verify candidate response after model/council execution.

        Return a GateDecision with action in:
          - "ALLOW": pass through to delivery
          - "REVISE": request a bounded revision attempt (provide revision_instructions)
          - "HOLD": hold delivery for missing evidence / failed external review
          - "ESCALATE": escalate to human / upstream agent
        """
        return None

    def on_escalate(
        self,
        ctx: RunContext,
        reason: str,
        details: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Optionally format escalation/lockdown state (e.g. into A2A input-required)."""
        return None
