"""L11 Pre-Intent Processor (Layer -1).

Extracts a structured IntentTree (intent_density, explicit_vector,
implicit_vector, deep_vector, constraints, requires_council) using an LLM
provider when available, with a deterministic offline heuristic fallback.
"""

from __future__ import annotations

import json
import re
from typing import List, Optional

from .providers import BaseProvider, ProviderError
from .models import IntentTree

INTENT_SYSTEM_PROMPT = (
    "You are the L11 Pre-Intent Processor (Layer -1).\n"
    "Analyze the user's input without answering it. Output ONLY valid JSON:\n"
    "{\n"
    '  "intent_density": <float 0.0 to 1.0>,\n'
    '  "explicit_vector": "<stated goal>",\n'
    '  "implicit_vector": "<underlying need>",\n'
    '  "deep_vector": "<strategic or architectural trajectory>",\n'
    '  "constraints": ["<constraint1>", "..."],\n'
    '  "requires_council": <boolean>\n'
    "}"
)

_HIGH_COMPLEXITY_MARKERS = (
    # English strategic / multi-system cues
    "strategy", "architecture", "multi-agent", "governance", "roadmap",
    "tradeoff", "trade-off", "migration", "compliance", "protocol",
    "red-team", "audit", "evaluate", "design a", "compare", "synthesize",
    "3-year", "five-year", "enterprise", "distributed", "security",
    # Traditional / Simplified Chinese strategic cues
    "策略", "架構", "治理", "整合", "協議", "合規", "評估", "設計",
    "比較", "遷移", "紅隊", "審計", "系統", "多模型", "路線圖", "風險",
)

_CONSTRAINT_PATTERNS = (
    re.compile(r"(?:must not|cannot|never|without|do not|only|under|at most|at least)[^.,;\n]{0,80}", re.I),
    re.compile(r"(?:不依賴|不要|不可|禁止|必須|只能|獨立|拆合|凍結)[^，。；\n]{0,40}"),
)


def _extract_json_object(raw: str) -> dict:
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.S)
        if not match:
            raise
        return json.loads(match.group(0))


def heuristic_parse_intent(message: str, density_threshold: float = 0.8) -> IntentTree:
    """Deterministic offline intent parser for zero-network operation or fallback."""
    cleaned = message.strip()
    lower = cleaned.lower()

    marker_hits = sum(1 for m in _HIGH_COMPLEXITY_MARKERS if m in lower)
    clause_count = len([c for c in re.split(r"[,.;!?\n，。；！？、]+", cleaned) if c.strip()])

    constraints: List[str] = []
    for pat in _CONSTRAINT_PATTERNS:
        for m in pat.findall(cleaned):
            val = m.strip()
            if val and val not in constraints:
                constraints.append(val)

    # Compute calibrated density in [0.10, 0.98]
    score = 0.15
    score += min(len(cleaned) / 350.0, 0.30)
    score += min(marker_hits * 0.16, 0.40)
    score += min(max(clause_count - 1, 0) * 0.05, 0.15)
    score += min(len(constraints) * 0.07, 0.15)
    density = round(min(max(score, 0.10), 0.98), 3)

    first_line = cleaned.splitlines()[0][:180] if cleaned else ""
    explicit = first_line
    implicit = (
        "Satisfy multi-dimensional constraints with verifiable structure"
        if density >= density_threshold
        else "Provide a direct, accurate response"
    )
    deep = (
        f"Coordinate structured analysis, ethical/risk framing, and evidence synthesis for: {first_line}"
        if density >= density_threshold
        else first_line
    )
    return IntentTree(
        intent_density=density,
        explicit_vector=explicit,
        implicit_vector=implicit,
        deep_vector=deep,
        requires_council=density >= density_threshold,
        constraints=constraints,
        parser_mode="heuristic",
    )


class IntentParser:
    """Parses raw user messages into L11 IntentTree objects."""

    def __init__(
        self,
        provider: Optional[BaseProvider] = None,
        *,
        density_threshold: float = 0.8,
        fallback_to_heuristic: bool = True,
    ) -> None:
        self.provider = provider
        self.density_threshold = density_threshold
        self.fallback_to_heuristic = fallback_to_heuristic

    def parse(self, message: str) -> IntentTree:
        if self.provider is None:
            return heuristic_parse_intent(message, self.density_threshold)

        try:
            resp = self.provider.generate(
                message,
                system=INTENT_SYSTEM_PROMPT,
                json_mode=True,
                max_tokens=400,
                temperature=0.0,
            )
            data = _extract_json_object(resp.text)
            density = float(data.get("intent_density", 0.5))
            density = round(min(max(density, 0.0), 1.0), 4)
            req_council = bool(
                data.get(
                    "requires_council",
                    data.get("requires_civilization_mode", density > self.density_threshold),
                )
            )
            constraints = data.get("constraints") or []
            if not isinstance(constraints, list):
                constraints = [str(constraints)]

            return IntentTree(
                intent_density=density,
                explicit_vector=str(data.get("explicit_vector") or message.strip()),
                implicit_vector=str(data.get("implicit_vector") or ""),
                deep_vector=str(data.get("deep_vector") or message.strip()),
                requires_council=req_council or (density > self.density_threshold),
                constraints=[str(c) for c in constraints],
                parser_mode=f"llm:{self.provider.model}",
                raw_output=resp.text,
            )
        except (ProviderError, ValueError, TypeError, json.JSONDecodeError):
            if not self.fallback_to_heuristic:
                raise
            return heuristic_parse_intent(message, self.density_threshold)
