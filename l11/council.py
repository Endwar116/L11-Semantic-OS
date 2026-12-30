"""L11 Multi-Model Council & Convergence Engine (pure Python, parallel execution).

Replaces the disconnected n8n workflow with concurrent execution via
`concurrent.futures.ThreadPoolExecutor`, proper merging of every member's
output, and partial-failure resilience.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Dict, List, Optional

from .providers import BaseProvider, ProviderError
from .models import CouncilResult, IntentTree, ModelResponse


@dataclass
class CouncilMember:
    """One specialist member of the Multi-Model Council."""

    name: str
    role_prompt: str
    provider: BaseProvider
    max_tokens: int = 1024
    temperature: float = 0.2


DEFAULT_ROLE_PROMPTS: Dict[str, str] = {
    "structure": (
        "You are the STRUCTURE module of the L11 Council. "
        "Provide a clear structural, logical, and engineering framework."
    ),
    "narrative": (
        "You are the NARRATIVE module of the L11 Council. "
        "Provide ethical depth, risk boundaries, and human-centered clarity."
    ),
    "information": (
        "You are the INFORMATION module of the L11 Council. "
        "Provide concrete data analysis, edge cases, and verifiable criteria."
    ),
}

CONVERGENCE_SYSTEM_PROMPT = (
    "You are the L11 Convergence Engine. Synthesize the specialist council outputs "
    "into ONE unified, coherent, high-precision response. Resolve contradictions "
    "explicitly, preserve verifiable facts and constraints, and do not fabricate evidence."
)


class MultiModelCouncil:
    """Runs specialist LLM members in parallel and converges their outputs."""

    def __init__(
        self,
        members: List[CouncilMember],
        convergence_provider: BaseProvider,
        *,
        max_workers: Optional[int] = None,
        min_quorum: int = 1,
    ) -> None:
        if not members:
            raise ValueError("MultiModelCouncil requires at least one member")
        self.members = list(members)
        self.convergence_provider = convergence_provider
        self.max_workers = max_workers or len(members)
        self.min_quorum = max(1, min(min_quorum, len(members)))

    def execute(
        self,
        *,
        prompt: str,
        intent: Optional[IntentTree] = None,
        convergence_suffix: str = "",
    ) -> CouncilResult:
        member_responses: Dict[str, ModelResponse] = {}
        failed_members: Dict[str, str] = {}

        def _run_member(member: CouncilMember) -> ModelResponse:
            member_prompt = prompt
            if intent and intent.deep_vector and intent.deep_vector not in prompt:
                member_prompt = (
                    f"Deep Intent: {intent.deep_vector}\n\n"
                    f"Request:\n{prompt}"
                )
            resp = member.provider.generate(
                member_prompt,
                system=member.role_prompt,
                max_tokens=member.max_tokens,
                temperature=member.temperature,
            )
            resp.role = member.name
            return resp

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            future_map = {pool.submit(_run_member, m): m for m in self.members}
            for fut in as_completed(future_map):
                member = future_map[fut]
                try:
                    member_responses[member.name] = fut.result()
                except Exception as exc:  # noqa: BLE001
                    failed_members[member.name] = str(exc)

        if len(member_responses) < self.min_quorum:
            raise ProviderError(
                f"Council quorum failed ({len(member_responses)}/{self.min_quorum} succeeded): {failed_members}"
            )

        # Preserve deterministic member ordering when building convergence input
        sections = []
        for m in self.members:
            if m.name in member_responses:
                r = member_responses[m.name]
                sections.append(f"[{m.name.upper()} ({r.family}/{r.model})]\n{r.text}")

        intent_block = (
            f"Intent Tree: {intent.to_dict()}\n\n"
            if intent is not None
            else ""
        )
        convergence_prompt = (
            f"Original Request:\n{prompt}\n\n"
            f"{intent_block}"
            f"--- Council Outputs ---\n"
            + "\n\n".join(sections)
            + "\n\n--- Task ---\nSynthesize into one unified response."
        )
        if convergence_suffix:
            convergence_prompt = f"{convergence_prompt}\n\n---\n\n{convergence_suffix}"

        synthesized = self.convergence_provider.generate(
            convergence_prompt,
            system=CONVERGENCE_SYSTEM_PROMPT,
            max_tokens=1536,
            temperature=0.2,
        )
        synthesized.role = "convergence"
        return CouncilResult(
            synthesized=synthesized,
            member_responses=member_responses,
            failed_members=failed_members,
        )
