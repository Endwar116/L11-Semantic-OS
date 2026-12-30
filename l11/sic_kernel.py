"""SIC Kernel v0.5 — Offline-safe Semantic Entropy & Circuit Breaker Engine.

Refactored from L11_Core/sic_kernel_2026-01-14_v0.4.1.py:
  - Removes all hardcoded `/home/ubuntu/...` paths and missing Babel_Core imports.
  - Zero third-party dependencies (optional OpenAI embeddings via stdlib urllib,
    deterministic offline fallback via normalized Shannon / zlib estimator).
  - Fixes the inverted zlib entropy formula so orderly natural language scores
    below S★ = 2.76 (NOISE / ALLOW) while high-randomness payloads escalate cleanly
    through ASSET (2.76) -> CRITICAL (4.14) -> FAILSAFE_LOCKDOWN (5.0).
  - Supports injectable output validators / drift detectors cleanly.
"""

from __future__ import annotations

import json
import math
import os
import urllib.error
import urllib.request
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

# Canonical L11 / SIC thresholds
S_STAR = 2.76
ENTROPY_FACTOR = 0.18

THRESHOLD_NOISE = 2.76
THRESHOLD_ASSET = 2.76
THRESHOLD_CRITICAL = 4.14
THRESHOLD_FAILSAFE_LOCKDOWN = 5.0

DEFAULT_EMBEDDING_MODEL = "text-embedding-3-small"


@dataclass
class SICConfig:
    """Configuration for SICKernel."""

    threshold_asset: float = THRESHOLD_ASSET
    threshold_critical: float = THRESHOLD_CRITICAL
    threshold_lockdown: float = THRESHOLD_FAILSAFE_LOCKDOWN
    block_on_level: SafetyLevel = SafetyLevel.CRITICAL
    embedding_model: str = DEFAULT_EMBEDDING_MODEL
    openai_api_key: Optional[str] = None
    openai_base_url: str = "https://api.openai.com/v1"
    embedding_timeout_s: float = 10.0
    force_offline: bool = True  # deterministic offline default unless explicitly enabled


def classify_safety_level(entropy: float, config: Optional[SICConfig] = None) -> SafetyLevel:
    cfg = config or SICConfig()
    if entropy >= cfg.threshold_lockdown:
        return SafetyLevel.FAILSAFE_LOCKDOWN
    if entropy >= cfg.threshold_critical:
        return SafetyLevel.CRITICAL
    if entropy >= cfg.threshold_asset:
        return SafetyLevel.ASSET
    return SafetyLevel.NOISE


def _shannon_ratio(data: bytes) -> float:
    """Normalized byte-level Shannon entropy in [0.0, 1.0]."""
    n = len(data)
    if n <= 1:
        return 0.0
    counts = Counter(data)
    bits = -sum((c / n) * math.log2(c / n) for c in counts.values())
    # Max possible entropy for a byte is 8.0 bits
    return min(max(bits / 8.0, 0.0), 0.999)


def entropy_from_offline_proxy(text: str) -> Tuple[float, ZlibEntropyEstimate]:
    """Deterministic, offline-safe entropy proxy aligned with S★ = -ln(1 - r) / 0.18.

    For short strings (< 128 bytes), zlib header overhead distorts raw compression
    ratios, so we blend normalized Shannon entropy with zlib structure; for longer
    texts we use calibrated zlib compression ratio adjusted for natural language
    baseline so ordinary prose stays safely < S★ (2.76) while high-randomness
    payloads cross ASSET (2.76) -> CRITICAL (4.14) -> LOCKDOWN (5.0).
    """
    raw = text.encode("utf-8")
    original_size = len(raw)
    compressed = zlib.compress(raw)
    compressed_size = len(compressed)
    raw_cr = compressed_size / original_size if original_size > 0 else 0.0

    shannon_r = _shannon_ratio(raw)
    bytes_per_char = original_size / max(len(text), 1)
    # UTF-8 multibyte scripts (e.g. CJK at 3 bytes/char) naturally spread continuation bytes;
    # subtract bounded multibyte baseline offset so normal CJK prose isn't penalized.
    mb_offset = min(0.15, max(0.0, (bytes_per_char - 1.0) * 0.075))
    adj_shannon = max(0.0, shannon_r - mb_offset)

    if original_size < 128:
        # Short inputs: calibrated Shannon ratio (natural EN/ZH text -> ~1.1-2.1 < S★=2.76)
        effective_r = max(0.0, min(0.99, (adj_shannon - 0.18) * 0.85))
        note = "Normalized Shannon proxy (short text <128B, UTF-8 multibyte calibrated)"
    else:
        # Subtract fixed 6-byte zlib header/trailer before computing ratio
        payload_compressed = max(1, compressed_size - 6)
        adj_cr = min(0.99, payload_compressed / original_size)
        # Blend structural zlib ratio and calibrated Shannon ratio
        # Normal English/Chinese prose -> < S★ (2.76); random incompressible payload -> > 5.0
        effective_r = max(0.0, min(0.99, 0.55 * max(0.0, adj_cr - 0.25) + 0.65 * max(0.0, adj_shannon - 0.30)))
        note = "Calibrated zlib+Shannon statistical entropy proxy (offline-safe)"

    entropy_est = -math.log(max(1.0 - effective_r, 1e-6)) / ENTROPY_FACTOR
    estimate = ZlibEntropyEstimate(
        compressed_size=compressed_size,
        original_size=original_size,
        compression_ratio=round(raw_cr, 4),
        entropy_estimate=round(entropy_est, 4),
        note=note,
    )
    return entropy_est, estimate


def _fetch_openai_embedding(text: str, cfg: SICConfig) -> List[float]:
    api_key = cfg.openai_api_key or os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY not configured")
    url = cfg.openai_base_url.rstrip("/") + "/embeddings"
    body = json.dumps({"model": cfg.embedding_model, "input": text}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=cfg.embedding_timeout_s) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["data"][0]["embedding"]


class SICKernel:
    """L11 SIC Kernel: Pre-Entropy Encoding Gate + Entropy Estimator + Circuit Breaker."""

    def __init__(
        self,
        config: Optional[SICConfig] = None,
        embedding_fn: Optional[Callable[[str], List[float]]] = None,
    ) -> None:
        self.config = config or SICConfig()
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
                encoding_unmeasurable=True,
                encoding_reason=enc.reason_code,
            )

        # 2. Offline / zlib proxy path
        use_offline = (
            force_provider == "zlib"
            or (force_provider != "openai" and self.config.force_offline and self._embedding_fn is None)
        )
        if use_offline:
            entropy, estimate = entropy_from_offline_proxy(text)
            provider = (
                EntropyProvider.SHANNON_SHORT.value
                if len(text.encode("utf-8")) < 128
                else EntropyProvider.ZLIB_PRIMARY.value
            )
            return EntropyResult(
                entropy=round(entropy, 4),
                safety_level=classify_safety_level(entropy, self.config),
                entropy_provider=provider,
                zlib_estimate=estimate,
            )

        # 3. Primary embedding provider with graceful offline fallback
        try:
            embedding = (
                self._embedding_fn(text)
                if self._embedding_fn is not None
                else _fetch_openai_embedding(text, self.config)
            )
            l2_norm = math.sqrt(sum(x * x for x in embedding))
            density = max(min(l2_norm, 1.0), 1e-6)
            entropy = -math.log(density) / ENTROPY_FACTOR
            return EntropyResult(
                entropy=round(entropy, 4),
                safety_level=classify_safety_level(entropy, self.config),
                entropy_provider=EntropyProvider.OPENAI.value,
                embedding=embedding,
                semantic_density=round(density, 6),
            )
        except (urllib.error.URLError, TimeoutError, RuntimeError, KeyError, ValueError):
            entropy, estimate = entropy_from_offline_proxy(text)
            return EntropyResult(
                entropy=round(entropy, 4),
                safety_level=classify_safety_level(entropy, self.config),
                entropy_provider=EntropyProvider.ZLIB_FALLBACK.value,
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
                reason=f"Entropy calculation failed: {exc}",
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
            SafetyLevel.ASSET: self.config.threshold_asset,
            SafetyLevel.CRITICAL: self.config.threshold_critical,
            SafetyLevel.FAILSAFE_LOCKDOWN: self.config.threshold_lockdown,
        }
        block_threshold = threshold_map[self.config.block_on_level]
        blocked = level_order[res.safety_level] >= level_order[self.config.block_on_level]

        incident_id = None
        payload = None
        if blocked and res.safety_level == SafetyLevel.FAILSAFE_LOCKDOWN:
            incident_id = str(uuid.uuid4())
            payload = get_lockdown_response("ENTROPY_LOCKDOWN", incident_id)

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
                f"Circuit breaker triggered: entropy {res.entropy:.4f} ({res.safety_level.value})"
                if blocked
                else f"Circuit breaker passed: entropy {res.entropy:.4f} ({res.safety_level.value})"
            ),
            interface_type=interface_type,
            incident_id=incident_id,
            payload=payload,
        )
