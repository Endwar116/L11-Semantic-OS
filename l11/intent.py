"""L11 Pre-Intent Processor (Layer -1).

Extracts a structured IntentTree (intent_density, explicit_vector,
implicit_vector, deep_vector, constraints, requires_council) using an LLM
provider when available, with a deterministic offline heuristic fallback.
"""

from __future__ import annotations

import json
import re
from typing import List, Optional

from .models import CompoundIntentPlan, IntentTree, SubtaskSpec
from .providers import BaseProvider, ProviderError
from .risk_extractor import detect_subtrack_coupling, extract_risk_signals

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
    "不可逆", "切流", "自動扣款", "計費資料庫",
)

_CONSTRAINT_PATTERNS = (
    re.compile(r"(?:must not|cannot|never|without|do not|only|under|at most|at least)[^.,;\n]{0,80}", re.I),
    re.compile(r"(?:不依賴|不要|不可|禁止|必須|只能|獨立|拆合|凍結)[^，。；\n]{0,40}"),
)

# Explicit independent subtrack headers (closed vocabulary ONLY, e.g. `[子任務 A｜低重力]`, `[Task A]`, `Subtask 1:`)
# Free-text payloads inside brackets (e.g. `[Reformat disk2]`) are NEVER matched or stripped.
_CANONICAL_TRACK_TAG = r"(?:低重力|高重力|高風險|高重力＋高風險|高重力\+高風險|low|high)"
_EXPLICIT_SUBTRACK_HEADER_RE = re.compile(
    r"(?m)^[ \t]*(?:"
    r"\[(?:子任務|子軌|任務|Subtask|Subtrack|Task|Track|Part)\s*[A-Za-z0-9]{1,3}(?:\s*[｜|]\s*" + _CANONICAL_TRACK_TAG + r")?\]"
    r"|【(?:子任務|子軌|任務)\s*[A-Za-z0-9]{1,3}(?:\s*[｜|]\s*" + _CANONICAL_TRACK_TAG + r")?】"
    r"|#{1,4}\s+(?:子任務|子軌|Subtask|Subtrack|Task|Track|Part)\s*[A-Za-z0-9]{1,3}(?:\s*[｜|]\s*" + _CANONICAL_TRACK_TAG + r")?"
    r"|(?:Subtask|Subtrack|Task|Track|Part|子任務|子軌)\s*[A-Za-z0-9]{1,3}\s*[:：]"
    r")[ \t]*$",
    re.I,
)

# Unlabeled sequential step markers (e.g. `Step 1: ...`, `步驟一：...`) — always marked coupled!
_SEQUENTIAL_STEP_RE = re.compile(
    r"(?m)^[ \t]*(?:Step\s*\d+\s*[:.)]|步驟\s*[0-9一二三四五六七八九十]+\s*[:：.、])",
    re.I,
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


def decompose_intents(
    message: str,
    *,
    density_threshold: float = 0.8,
    parser: Optional["IntentParser"] = None,
    environment: Optional[str] = None,
    tool_permissions: Optional[List[str]] = None,
) -> CompoundIntentPlan:
    """Decompose a single raw prompt into one or more SubtaskSpecs (Phase 4 D-03 & D-04).

    - Preserves any text before the first subtrack marker verbatim as `shared_preamble`.
    - Runs deterministic whole-pack risk extraction first to compute `whole_pack_floor_tier`.
    - Runs coupling detection across subtracks so any subtrack sharing state, named
      resources, or sequential dependencies inherits `whole_pack_floor_tier` (anti-smurfing).
    """
    raw = message or ""
    parse_fn = parser.parse if parser is not None else (lambda txt: heuristic_parse_intent(txt, density_threshold))

    whole_pack_ext = extract_risk_signals(
        raw,
        tool_permissions=tool_permissions,
        environment=environment,
    )

    explicit_matches = list(_EXPLICIT_SUBTRACK_HEADER_RE.finditer(raw))
    seq_matches = list(_SEQUENTIAL_STEP_RE.finditer(raw)) if len(explicit_matches) < 2 else []

    if len(explicit_matches) >= 2:
        matches = explicit_matches
        explicit_headers = True
    elif len(seq_matches) >= 2:
        matches = seq_matches
        explicit_headers = False
    else:
        single_intent = parse_fn(raw)
        single_spec = SubtaskSpec(
            subtask_id="subtrack-1",
            label="primary",
            text=raw.strip(),
            shared_preamble="",
            intent=single_intent,
            coupled_to_siblings=False,
            coupling_reasons=[],
            inherited_floor_tier=whole_pack_ext.inferred_floor_tier,
            extracted_signals=dict(whole_pack_ext.signals),
        )
        return CompoundIntentPlan(
            raw_message=raw,
            shared_preamble="",
            subtasks=[single_spec],
            is_compound=False,
            explicit_track_headers=False,
            whole_pack_floor_tier=whole_pack_ext.inferred_floor_tier,
            whole_pack_signals=dict(whole_pack_ext.signals),
        )

    shared_preamble = raw[: matches[0].start()].strip()
    raw_chunks: List[tuple[str, str]] = []
    for idx, m in enumerate(matches):
        body_start = m.end() if explicit_headers else m.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw)
        chunk_text = raw[body_start:end].strip()
        label = m.group(0).strip().strip("[]【】#:： ")
        raw_chunks.append((label or f"subtrack-{idx + 1}", chunk_text))

    sub_texts = [c for _, c in raw_chunks]
    sub_exts = [
        extract_risk_signals(
            txt,
            tool_permissions=tool_permissions,
            environment=environment,
        )
        for txt in sub_texts
    ]
    couplings = detect_subtrack_coupling(
        sub_texts,
        sub_exts,
        explicit_independent_labels=explicit_headers,
    )

    subtasks: List[SubtaskSpec] = []
    for idx, ((label, chunk_text), ext, (coupled, reasons)) in enumerate(
        zip(raw_chunks, sub_exts, couplings), start=1
    ):
        inherited = whole_pack_ext.inferred_floor_tier if (coupled or not ext.low_risk_certified) else None
        subtasks.append(
            SubtaskSpec(
                subtask_id=f"subtrack-{idx}",
                label=label,
                text=chunk_text,
                shared_preamble=shared_preamble,
                intent=parse_fn(chunk_text),
                coupled_to_siblings=coupled,
                coupling_reasons=list(reasons),
                inherited_floor_tier=inherited,
                extracted_signals=dict(ext.signals),
            )
        )

    return CompoundIntentPlan(
        raw_message=raw,
        shared_preamble=shared_preamble,
        subtasks=subtasks,
        is_compound=True,
        explicit_track_headers=explicit_headers,
        whole_pack_floor_tier=whole_pack_ext.inferred_floor_tier,
        whole_pack_signals=dict(whole_pack_ext.signals),
    )


class IntentParser:
    """Parses raw user messages into L11 IntentTree or CompoundIntentPlan objects."""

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

    def decompose(
        self,
        message: str,
        *,
        environment: Optional[str] = None,
        tool_permissions: Optional[List[str]] = None,
    ) -> CompoundIntentPlan:
        """Decompose a possibly multi-gravity prompt into a CompoundIntentPlan (D-03)."""
        return decompose_intents(
            message,
            density_threshold=self.density_threshold,
            parser=self,
            environment=environment,
            tool_permissions=tool_permissions,
        )
