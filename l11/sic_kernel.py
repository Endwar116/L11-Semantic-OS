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
# proxy (dimensionless score in [0.0, 1.0], calibrated on split tuning/eval
# multi-sample corpora; NOT SIC 4D semantic entropy).
OFFLINE_RANDOMNESS_ELEVATED = 0.45
OFFLINE_RANDOMNESS_CRITICAL = 0.60
OFFLINE_RANDOMNESS_LOCKDOWN = 0.80

DEFAULT_EMBEDDING_MODEL = "text-embedding-3-small"

_BENIGN_CLASS_PAIRS = frozenset({
    ("UP", "LO"),
    ("CJK", "CJK"),
    ("LO", "LO"),
    ("UP", "UP"),
    ("DG", "DG"),
})
_BENIGN_CODE_OPS = frozenset({
    "->", "==", "!=", "<=", ">=", "::", "//", "/*", "*/",
    "()", "[]", "{}", '",', "',", "):", "],", "},", '":', "':", '",', '":',
})


@dataclass
class SICConfig:
    """Configuration for SICKernel offline byte-randomness circuit breaker."""

    threshold_elevated: float = OFFLINE_RANDOMNESS_ELEVATED
    threshold_critical: float = OFFLINE_RANDOMNESS_CRITICAL
    threshold_lockdown: float = OFFLINE_RANDOMNESS_LOCKDOWN
    block_on_level: SafetyLevel = SafetyLevel.CRITICAL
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
    if ch.isspace():
        return "SP"
    cp = ord(ch)
    if (
        0x4E00 <= cp <= 0x9FFF
        or 0x3400 <= cp <= 0x4DBF
        or 0x3000 <= cp <= 0x303F
        or 0xFF00 <= cp <= 0xFFEF
    ):
        return "CJK"
    if "a" <= ch <= "z":
        return "LO"
    if "A" <= ch <= "Z":
        return "UP"
    if "0" <= ch <= "9":
        return "DG"
    return "SY"


def offline_byte_randomness_proxy(text: str) -> Tuple[float, ZlibEntropyEstimate]:
    """Deterministic offline byte/character randomness proxy in `[0.0, 1.0]`.

    Decoupled from SIC 4D semantic entropy (`S★`). Combines four smooth,
    cliff-free statistical signals across scripts (ZH, EN, mixed ZH+EN, code,
    and random/opaque blobs):
      1. Intra-token chaotic character-class transitions & long opaque ASCII runs.
      2. Distinct ASCII symbol diversity and density.
      3. Character-level normalized Shannon entropy (avoids penalizing UTF-8
         multibyte continuation bytes).
      4. Smoothly ramped, script-adjusted zlib payload compressibility (no 128B cliff).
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
        classes = [_char_class(c) for c in tok]
        tok_ascii_classes = {cl for cl in classes if cl in ("LO", "UP", "DG", "SY")}
        if (
            len(tok) >= 24
            and len(tok_ascii_classes) >= 3
            and "CJK" not in classes
            and not tok.startswith(("http://", "https://", "file://", "/", "sha256:"))
        ):
            long_opaque_chars += len(tok)

        for i in range(len(tok) - 1):
            a, b = classes[i], classes[i + 1]
            total_pairs += 1
            if a == b:
                if a == "SY" and tok[i] != tok[i + 1]:
                    if (tok[i] + tok[i + 1]) not in _BENIGN_CODE_OPS:
                        chaotic_switches += 1
                continue
            if (a, b) in _BENIGN_CLASS_PAIRS:
                continue
            if a == "CJK" or b == "CJK":
                continue
            if tok[i] in "_-./:," or tok[i + 1] in "_-./:,":
                continue
            if a in ("LO", "UP", "DG") and b == "SY" and i == len(tok) - 2:
                continue
            if a == "SY" and b in ("LO", "UP", "DG") and i == 0:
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

    structural_anom = min(1.0, chaos_rate * 2.0 + opaque_ratio * 0.55)
    score = (
        0.52 * structural_anom
        + 0.22 * (sym_chaos * char_h_norm)
        + (0.14 + 0.12 * w_zlib) * (cr_norm * char_h_norm)
    )
    score = round(min(max(score, 0.0), 1.0), 4)

    estimate = ZlibEntropyEstimate(
        compressed_size=compressed_size,
        original_size=n_bytes,
        compression_ratio=round(raw_cr, 4),
        entropy_estimate=score,
        note=(
            "Offline byte-randomness proxy in [0,1] "
            "(decoupled from SIC 4D semantic entropy; smooth multi-script calibration)"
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
        blocked = level_order[res.safety_level] >= level_order[self.config.block_on_level]

        incident_id = None
        payload = None
        if blocked and res.safety_level == SafetyLevel.FAILSAFE_LOCKDOWN:
            incident_id = str(uuid.uuid4())
            payload = get_lockdown_response("RANDOMNESS_LOCKDOWN", incident_id)

        return CircuitBreakerResult(
            blocked=blocked,
            reason=(
                f"Safety level {res.safety_level.value} >= {self.config.block_on_level.value}"
                if blocked
                else f"Safety level {res.safety_level.value} permitted"
            ),
            entropy=res.entropy,
            threshold=block_threshold,
            safety_level=res.safety_level,
            message=(
                f"Circuit breaker triggered: offline_randomness {res.entropy:.4f} ({res.safety_level.value})"
                if blocked
                else f"Circuit breaker passed: offline_randomness {res.entropy:.4f} ({res.safety_level.value})"
            ),
            interface_type=interface_type,
            incident_id=incident_id,
            payload=payload,
        )
