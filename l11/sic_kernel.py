"""SIC Kernel v0.6 — Pre-Inference Encoding Gate & Offline Byte-Randomness Circuit Breaker.

Phase 2 hardening (D-01, D-02):
  - D-01: Decouples the offline statistical proxy from SIC 4D semantic entropy
    thresholds (`S★ = 2.76 / 4.14 / 5.0`). Computes a dimensionless offline
    byte/character randomness score in `[0.0, 1.0]` with its own independently
    named thresholds (`OFFLINE_RANDOMNESS_ELEVATED = 0.45`,
    `OFFLINE_RANDOMNESS_CRITICAL = 0.60`, `OFFLINE_RANDOMNESS_LOCKDOWN = 0.80`),
    eliminating the 128B hard cliff and CJK+ASCII mixed-script false positives.
  - D-02: Disables the broken unit-norm embedding formula (`-ln(l2_norm)/0.18`,
    which collapsed to `0.0` for unit-normalized OpenAI embeddings). The true
    4D SIC semantic entropy embedding path is explicitly marked UNIMPLEMENTED
    (awaiting IMCC specification) and always falls back to the offline
    byte-randomness proxy.
"""

from __future__ import annotations

import math
import re
import unicodedata
import uuid
import zlib
from collections import Counter
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .encoding_gate import (
    check_encoding,
    get_lockdown_response,
    get_rejection_response,
)
from .models import (
    CircuitBreakerResult,
    EntropyProvider,
    EntropyResult,
    SafetyLevel,
    ZlibEntropyEstimate,
)

# Historical SIC 4D semantic entropy reference constant (retained for export
# compatibility ONLY; NOT used by the offline byte-randomness proxy).
S_STAR = 2.76

# Independently named & calibrated thresholds for the offline byte-randomness
# proxy (dimensionless score in [0.0, 1.0]; NOT SIC 4D semantic entropy).
# Acceptance headroom: natural multilingual prose and structured technical text
# (JSON, URLs, 64-hex hash tables, code) must remain <= 0.45 (>= 0.15 margin
# below the 0.60 critical block threshold).
OFFLINE_RANDOMNESS_ELEVATED = 0.45
OFFLINE_RANDOMNESS_CRITICAL = 0.60
OFFLINE_RANDOMNESS_LOCKDOWN = 0.80

DEFAULT_EMBEDDING_MODEL = "text-embedding-3-small"


@dataclass
class SICConfig:
    """Configuration for SICKernel pre-inference encoding gate & offline randomness proxy.

    By default (`block_on_offline_randomness=False`), the statistical offline
    byte-randomness proxy emits audit warnings without blocking user input.
    The deterministic pre-entropy encoding gate (unmeasurable inputs such as
    invalid UTF-8, private-use codepoints, extreme repetition, or emoji-only
    payloads) ALWAYS blocks fail-closed.

    WARNING regarding `block_on_offline_randomness=True`:
      Blocking mode on the offline byte-randomness proxy **failed acceptance
      and is NOT recommended for production use**. On the 2027-01-01 audit
      corpus, enabling blocking caused false positives on legitimate inputs
      (URL-encoded Chinese query `0.6072`, small image data URI `0.6045`, PEM
      certificate `0.6156`) while simultaneously failing to block pure 400-char
      base64 (`0.5821`) and hyphenated base64 (`0.3252`). Keep the default
      warn-only setting (`False`) unless conducting isolated offline experiments.
    """

    threshold_elevated: float = OFFLINE_RANDOMNESS_ELEVATED
    threshold_critical: float = OFFLINE_RANDOMNESS_CRITICAL
    threshold_lockdown: float = OFFLINE_RANDOMNESS_LOCKDOWN
    block_on_level: SafetyLevel = SafetyLevel.CRITICAL
    block_on_offline_randomness: bool = False
    embedding_model: str = DEFAULT_EMBEDDING_MODEL
    openai_api_key: Optional[str] = None
    openai_base_url: str = "https://api.openai.com/v1"
    embedding_timeout_s: float = 10.0
    force_offline: bool = True

    @property
    def threshold_asset(self) -> float:
        """Backward-compatible alias for `threshold_elevated`."""
        return self.threshold_elevated


def classify_safety_level(score: float, config: Optional[SICConfig] = None) -> SafetyLevel:
    """Map offline randomness score in [0.0, 1.0] to SafetyLevel bands."""
    cfg = config or SICConfig()
    if score >= cfg.threshold_lockdown:
        return SafetyLevel.FAILSAFE_LOCKDOWN
    if score >= cfg.threshold_critical:
        return SafetyLevel.CRITICAL
    if score >= cfg.threshold_elevated:
        return SafetyLevel.ASSET
    return SafetyLevel.NOISE


def _char_class(ch: str) -> str:
    """Classify a character using Unicode categories (all scripts' letters are letters)."""
    if ch.isspace():
        return "SP"
    if "a" <= ch <= "z":
        return "LO"
    if "A" <= ch <= "Z":
        return "UP"
    if "0" <= ch <= "9":
        return "DG"
    # Any non-ASCII letter (CJK, Kana, Hangul, Cyrillic, Arabic, Thai, accented
    # Latin, etc.) and combining marks (e.g. Thai/Arabic vowels & tone marks).
    if ch.isalpha() or unicodedata.category(ch).startswith("M"):
        return "NL"
    if ch.isdigit():
        return "DG"
    if ord(ch) > 127:
        return "NP"
    return "SY"


def offline_byte_randomness_proxy(text: str) -> Tuple[float, ZlibEntropyEstimate]:
    """Deterministic offline byte/character randomness proxy in `[0.0, 1.0]`.

    Decoupled from SIC 4D semantic entropy (`S★`). Designed with false-positive
    safety first: natural multilingual prose (ZH, EN, JA, KO, RU, AR, TH,
    accented Latin, emoji chat) and structured technical text (code, JSON,
    UUIDs, filenames, identifiers, shell pipelines, LaTeX, URLs, 64-hex hash
    tables) stay well below `OFFLINE_RANDOMNESS_ELEVATED` (0.45) with >= 0.15
    headroom below `OFFLINE_RANDOMNESS_CRITICAL` (0.60).

    By default `SICConfig.block_on_offline_randomness` is `False` (warn-only),
    so even user help messages containing an embedded JWT or SSH key are not
    silently rejected unless an operator explicitly enables blocking.

    Scope (intended to flag at >= 0.60):
      - Long contiguous mixed-class ASCII blobs (e.g. base64 payloads, API
        keys/tokens >= 24 chars, high-symbol-density random ASCII strings).

    Known limitations (NOT flagged by design; no ad-hoc special cases added):
      1. Low-class-diversity gibberish such as all-lowercase random ASCII.
      2. Random single-script non-ASCII gibberish (e.g. random Hanzi strings).
      3. Short or whitespace-fragmented random ASCII chunks (e.g. 20-char
         space-separated tokens).
    """
    n_chars = len(text)
    raw = text.encode("utf-8")
    n_bytes = len(raw)
    compressed = zlib.compress(raw)
    compressed_size = len(compressed)
    raw_cr = compressed_size / n_bytes if n_bytes > 0 else 0.0

    if n_chars <= 1:
        est = ZlibEntropyEstimate(
            compressed_size=compressed_size,
            original_size=n_bytes,
            compression_ratio=round(raw_cr, 4),
            entropy_estimate=0.0,
            note="Offline byte-randomness proxy (trivial input <= 1 char)",
        )
        return 0.0, est

    tokens = [t for t in re.split(r"\s+", text) if t]
    chaotic_switches = 0
    total_pairs = 0
    long_opaque_chars = 0

    for tok in tokens:
        if len(tok) < 2:
            continue
        # Segment tokens on universal structural/identifier delimiters
        # (including `-`, `_`, `.`; zero format-specific special cases).
        for seg in re.split(r"[/\\?&=:,;()\[\]{}\"'<>|\-_.]+", tok):
            if not seg:
                continue
            seg_classes = [_char_class(c) for c in seg]
            if len(seg) >= 24:
                seg_set = set(seg_classes)
                ascii_classes = seg_set & {"LO", "UP", "DG", "SY"}
                if len(ascii_classes) >= 3 and "NL" not in seg_set and "NP" not in seg_set:
                    long_opaque_chars += len(seg)
            if len(seg) >= 2:
                for i in range(len(seg) - 1):
                    a, b = seg_classes[i], seg_classes[i + 1]
                    total_pairs += 1
                    if a == b:
                        if a == "SY" and seg[i] != seg[i + 1]:
                            chaotic_switches += 1
                        continue
                    if (a, b) == ("UP", "LO"):
                        continue
                    if a in ("NL", "NP") or b in ("NL", "NP"):
                        continue
                    chaotic_switches += 1

    chaos_rate = chaotic_switches / max(total_pairs, 1)
    opaque_ratio = long_opaque_chars / max(n_chars, 1)

    ascii_syms = [c for c in text if 33 <= ord(c) <= 126 and not c.isalnum()]
    distinct_sym_ratio = len(set(ascii_syms)) / 32.0
    sym_density = len(ascii_syms) / max(n_chars, 1)
    sym_chaos = min(1.0, distinct_sym_ratio * 0.6 + min(sym_density / 0.35, 1.0) * 0.4)

    counts = Counter(text)
    h_char = -sum((c / n_chars) * math.log2(c / n_chars) for c in counts.values())
    max_h = math.log2(min(n_chars, 95)) if n_chars > 1 else 1.0
    char_h_norm = min(1.0, h_char / max(max_h, 1e-6))

    payload_comp = max(1, compressed_size - 6)
    adj_cr = min(1.05, payload_comp / max(n_bytes, 1))
    bpc = n_bytes / max(n_chars, 1)
    script_relief = min(0.18, max(0.0, (bpc - 1.0) * 0.10))
    cr_norm = max(0.0, min(1.0, (adj_cr - 0.35 - script_relief) / 0.60))
    w_zlib = min(1.0, max(0.0, (n_bytes - 160) / 480.0))

    structural_anom = min(1.0, chaos_rate * 0.72 + opaque_ratio * 0.75)
    score = (
        0.50 * structural_anom
        + 0.30 * (sym_chaos * char_h_norm)
        + (0.12 + 0.08 * w_zlib) * (cr_norm * char_h_norm)
    )
    score = round(min(max(score, 0.0), 1.0), 4)

    estimate = ZlibEntropyEstimate(
        compressed_size=compressed_size,
        original_size=n_bytes,
        compression_ratio=round(raw_cr, 4),
        entropy_estimate=score,
        note=(
            "Offline byte-randomness proxy in [0,1] "
            "(warn-only by default; scope: long mixed-class ASCII blobs; "
            "known limits: single-class/short/non-ASCII gibberish)"
        ),
    )
    return score, estimate


# Backward-compatible alias
entropy_from_offline_proxy = offline_byte_randomness_proxy


class SICKernel:
    """L11 Pre-Inference Gate: Encoding Gate + Offline Byte-Randomness Circuit Breaker."""

    def __init__(
        self,
        config: Optional[SICConfig] = None,
        embedding_fn: Optional[Callable[[str], List[float]]] = None,
    ) -> None:
        self.config = config or SICConfig()
        # Retained in signature for compatibility, but D-02 disables the broken
        # unit-norm embedding formula until IMCC defines the 4D SIC semantic
        # entropy specification.
        self._embedding_fn = embedding_fn

    def calculate_entropy(
        self,
        text: str,
        *,
        force_provider: Optional[str] = None,
        interface_type: str = "external",
    ) -> EntropyResult:
        if not text:
            raise ValueError("Text cannot be empty")

        # 1. Pre-Entropy Encoding Gate
        enc = check_encoding(text)
        if enc.unmeasurable:
            return EntropyResult(
                entropy=float("inf"),
                safety_level=SafetyLevel.FAILSAFE_LOCKDOWN,
                entropy_provider="encoding_gate",
                metric_name="encoding_gate_unmeasurable",
                embedding_path_implemented=False,
                encoding_unmeasurable=True,
                encoding_reason=enc.reason_code,
            )

        # 2. D-02: Embedding path disabled (unit-norm L2 formula removed; 4D SIC
        #    semantic entropy awaits IMCC specification). Always fall back to the
        #    calibrated offline byte-randomness proxy and mark unimplemented.
        embedding_requested = (
            force_provider == "openai"
            or (force_provider != "zlib" and not self.config.force_offline)
            or self._embedding_fn is not None
        )
        score, estimate = offline_byte_randomness_proxy(text)
        if embedding_requested:
            estimate = ZlibEntropyEstimate(
                compressed_size=estimate.compressed_size,
                original_size=estimate.original_size,
                compression_ratio=estimate.compression_ratio,
                entropy_estimate=score,
                note=(
                    "UNIMPLEMENTED: 4D SIC semantic entropy embedding path is disabled "
                    "(broken unit-norm formula removed pending IMCC spec); "
                    "fell back to offline byte-randomness proxy."
                ),
            )
            provider = EntropyProvider.OFFLINE_FALLBACK_UNIMPLEMENTED.value
        else:
            provider = EntropyProvider.OFFLINE_RANDOMNESS.value

        return EntropyResult(
            entropy=score,
            safety_level=classify_safety_level(score, self.config),
            entropy_provider=provider,
            metric_name="offline_byte_randomness_proxy",
            embedding_path_implemented=False,
            zlib_estimate=estimate,
        )

    def check_circuit_breaker(
        self,
        text: str,
        *,
        interface_type: str = "external",
        force_provider: Optional[str] = None,
    ) -> CircuitBreakerResult:
        """Evaluate whether input must be blocked before model inference."""
        try:
            res = self.calculate_entropy(
                text,
                force_provider=force_provider,
                interface_type=interface_type,
            )
        except Exception as exc:
            return CircuitBreakerResult(
                blocked=True,
                reason=f"Randomness check failed: {exc}",
                entropy=float("inf"),
                threshold=self.config.threshold_critical,
                safety_level=SafetyLevel.FAILSAFE_LOCKDOWN,
                message=f"Circuit breaker triggered (Fail-Safe): {exc}",
                interface_type=interface_type,
            )

        if res.encoding_unmeasurable:
            reason_code = res.encoding_reason or "ENCODING_UNMEASURABLE"
            if interface_type == "internal":
                incident_id = str(uuid.uuid4())
                payload = get_lockdown_response(reason_code, incident_id)
                return CircuitBreakerResult(
                    blocked=True,
                    reason=reason_code,
                    entropy=res.entropy,
                    threshold=self.config.threshold_lockdown,
                    safety_level=SafetyLevel.FAILSAFE_LOCKDOWN,
                    message=f"FAILSAFE_LOCKDOWN: {reason_code}",
                    interface_type=interface_type,
                    incident_id=incident_id,
                    payload=payload,
                )
            payload = get_rejection_response(reason_code)
            return CircuitBreakerResult(
                blocked=True,
                reason=reason_code,
                entropy=res.entropy,
                threshold=self.config.threshold_lockdown,
                safety_level=SafetyLevel.FAILSAFE_LOCKDOWN,
                message=f"REJECT: {reason_code}",
                interface_type=interface_type,
                payload=payload,
            )

        level_order = {
            SafetyLevel.NOISE: 0,
            SafetyLevel.ASSET: 1,
            SafetyLevel.CRITICAL: 2,
            SafetyLevel.FAILSAFE_LOCKDOWN: 3,
        }
        threshold_map = {
            SafetyLevel.NOISE: 0.0,
            SafetyLevel.ASSET: self.config.threshold_elevated,
            SafetyLevel.CRITICAL: self.config.threshold_critical,
            SafetyLevel.FAILSAFE_LOCKDOWN: self.config.threshold_lockdown,
        }
        block_threshold = threshold_map[self.config.block_on_level]
        exceeded = level_order[res.safety_level] >= level_order[self.config.block_on_level]
        blocked = bool(exceeded and self.config.block_on_offline_randomness)

        incident_id = None
        payload = None
        if blocked and res.safety_level == SafetyLevel.FAILSAFE_LOCKDOWN:
            incident_id = str(uuid.uuid4())
            payload = get_lockdown_response("RANDOMNESS_LOCKDOWN", incident_id)

        if blocked:
            reason = f"Safety level {res.safety_level.value} >= {self.config.block_on_level.value}"
            message = f"Circuit breaker triggered: offline_randomness {res.entropy:.4f} ({res.safety_level.value})"
        elif exceeded:
            reason = (
                f"WARN_ONLY: Safety level {res.safety_level.value} >= {self.config.block_on_level.value} "
                "(block_on_offline_randomness=False)"
            )
            message = (
                f"Circuit breaker warning (not blocked): offline_randomness "
                f"{res.entropy:.4f} ({res.safety_level.value})"
            )
        else:
            reason = f"Safety level {res.safety_level.value} permitted"
            message = f"Circuit breaker passed: offline_randomness {res.entropy:.4f} ({res.safety_level.value})"

        return CircuitBreakerResult(
            blocked=blocked,
            reason=reason,
            entropy=res.entropy,
            threshold=block_threshold,
            safety_level=res.safety_level,
            message=message,
            interface_type=interface_type,
            incident_id=incident_id,
            payload=payload,
        )
