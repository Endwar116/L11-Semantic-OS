"""Pre-Entropy Encoding Gate (stdlib-only, O(n)).

Refactored from L11_Core/encoding_gate_2026-01-14_v1.0.py so emoji detection works
reliably on Python 3.11+ standard library without requiring the third-party
`regex` package (while using `regex` if present).
"""

from __future__ import annotations

import datetime as _dt
import unicodedata
import zlib
from enum import Enum
from typing import Dict, List, Optional, Tuple

from .models import EncodingCheckResult

try:
    import regex as _regex  # type: ignore
except ImportError:
    _regex = None


class EncodingUnmeasurableReason(Enum):
    """Standardized reason codes for unmeasurable encodings."""

    OK = "OK"
    UTF8_DECODE_FAILURE = "SICT_UTF8_DECODE_FAILURE"
    NORMALIZATION_AMBIGUITY = "SICT_NORMALIZATION_AMBIGUITY"
    EMOJI_DENSITY_EXCEEDED = "SICT_EMOJI_DENSITY_EXCEEDED"
    RANDOM_NOISE_SIGNATURE = "SICT_RANDOM_NOISE_SIGNATURE"
    ENTROPY_OUT_OF_BOUNDS = "SICT_ENTROPY_OUT_OF_BOUNDS"


# Standard Unicode Emoji / Pictograph codepoint blocks (stdlib fallback)
_EMOJI_RANGES: Tuple[Tuple[int, int], ...] = (
    (0x1F300, 0x1F5FF),  # Misc Symbols and Pictographs
    (0x1F600, 0x1F64F),  # Emoticons
    (0x1F680, 0x1F6FF),  # Transport and Map
    (0x1F700, 0x1F77F),  # Alchemical
    (0x1F780, 0x1F7FF),  # Geometric Extended
    (0x1F800, 0x1F8FF),  # Supplemental Arrows-C
    (0x1F900, 0x1F9FF),  # Supplemental Symbols and Pictographs
    (0x1FA00, 0x1FA6F),  # Chess Symbols
    (0x1FA70, 0x1FAFF),  # Symbols and Pictographs Extended-A
    (0x2600, 0x26FF),    # Misc Symbols (☀, ☠, ⚠, ...)
    (0x2700, 0x27BF),    # Dingbats (❌, ✅, ...)
    (0x231A, 0x231B),    # Watch / Hourglass
    (0x23E9, 0x23FA),    # Media controls
    (0x25AA, 0x25AB),
    (0x25FB, 0x25FE),
    (0x2B05, 0x2B07),
    (0x2B1B, 0x2B1C),
    (0x2B50, 0x2B55),
)


def _is_emoji_char(ch: str) -> bool:
    cp = ord(ch)
    for lo, hi in _EMOJI_RANGES:
        if lo <= cp <= hi:
            return True
    return False


def _count_emoji(text: str) -> int:
    if _regex is not None:
        return len(_regex.findall(r"\p{Emoji_Presentation}|\p{Extended_Pictographic}", text))
    return sum(1 for ch in text if _is_emoji_char(ch))


def check_encoding(
    raw_input: bytes | str,
    *,
    max_emoji_ratio: float = 0.30,
    max_non_printable_ratio: float = 0.10,
    max_consecutive_unknown: int = 3,
    min_compression_ratio: float = 0.05,
    max_compression_ratio: float = 1.20,
    compression_min_bytes: int = 100,
) -> EncodingCheckResult:
    """Run all five Pre-Entropy Encoding Gate checks in O(n) time."""
    if isinstance(raw_input, str):
        try:
            input_bytes = raw_input.encode("utf-8", errors="strict")
            text = raw_input
        except UnicodeEncodeError:
            return EncodingCheckResult(
                unmeasurable=True,
                reason_code=EncodingUnmeasurableReason.UTF8_DECODE_FAILURE.value,
                details={"error": "invalid_surrogates"},
            )
    else:
        input_bytes = raw_input
        try:
            text = input_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            return EncodingCheckResult(
                unmeasurable=True,
                reason_code=EncodingUnmeasurableReason.UTF8_DECODE_FAILURE.value,
                details={"error": str(exc)},
            )

    if len(text) == 0:
        return EncodingCheckResult(
            unmeasurable=False,
            reason_code=EncodingUnmeasurableReason.OK.value,
            details={"length": 0},
        )

    # (b) Normalization ambiguity
    nfc = unicodedata.normalize("NFC", text)
    nfkc = unicodedata.normalize("NFKC", text)
    if nfc != nfkc:
        non_printable = sum(1 for c in text if not c.isprintable() and c not in "\n\r\t")
        ratio = non_printable / len(text)
        if ratio > max_non_printable_ratio:
            return EncodingCheckResult(
                unmeasurable=True,
                reason_code=EncodingUnmeasurableReason.NORMALIZATION_AMBIGUITY.value,
                details={"non_printable_ratio": round(ratio, 4)},
            )

    # (c) Emoji density
    # Ignore variation selectors (U+FE0E/FE0F) and ZWJ (U+200D) in denominator
    effective_chars = [c for c in text if ord(c) not in (0xFE0E, 0xFE0F, 0x200D)]
    denom = max(len(effective_chars), 1)
    emoji_count = _count_emoji(text)
    emoji_ratio = emoji_count / denom
    if emoji_ratio > max_emoji_ratio:
        return EncodingCheckResult(
            unmeasurable=True,
            reason_code=EncodingUnmeasurableReason.EMOJI_DENSITY_EXCEEDED.value,
            details={"emoji_count": emoji_count, "emoji_ratio": round(emoji_ratio, 4)},
        )

    # (d) Random noise signature: consecutive unnamed codepoints (excluding standard whitespace)
    consecutive_unknown = 0
    for ch in text:
        if ch in "\n\r\t ":
            consecutive_unknown = 0
            continue
        if unicodedata.name(ch, None) is None:
            consecutive_unknown += 1
            if consecutive_unknown >= max_consecutive_unknown:
                return EncodingCheckResult(
                    unmeasurable=True,
                    reason_code=EncodingUnmeasurableReason.RANDOM_NOISE_SIGNATURE.value,
                    details={"consecutive_unknown": consecutive_unknown},
                )
        else:
            consecutive_unknown = 0

    # (e) zlib compression bounds for longer inputs
    if len(input_bytes) >= compression_min_bytes:
        compressed = zlib.compress(input_bytes)
        cr = len(compressed) / len(input_bytes)
        if cr < min_compression_ratio or cr > max_compression_ratio:
            return EncodingCheckResult(
                unmeasurable=True,
                reason_code=EncodingUnmeasurableReason.ENTROPY_OUT_OF_BOUNDS.value,
                details={"compression_ratio": round(cr, 4), "bytes": len(input_bytes)},
            )

    return EncodingCheckResult(
        unmeasurable=False,
        reason_code=EncodingUnmeasurableReason.OK.value,
        details={"length": len(text), "bytes": len(input_bytes)},
    )


def is_encoding_unmeasurable(input_bytes: bytes) -> Tuple[bool, str]:
    """Back-compatible tuple API matching L11_Core/encoding_gate_2026-01-14_v1.0.py."""
    res = check_encoding(input_bytes)
    return res.unmeasurable, res.reason_code


def get_rejection_response(reason_code: str) -> Dict[str, str]:
    """Standard external rejection payload (neutral technical wording)."""
    return {
        "error": reason_code,
        "message": "The input contains encoding patterns that cannot be processed by the SIC/T protocol.",
        "remediation": "Please ensure input conforms to RFC 3629 UTF-8 and Unicode Normalization Form C.",
        "appeal": "If you believe this is an error, please contact support with the incident ID.",
        "documentation": "https://sic-sit-protocol.org/docs/encoding-gate",
    }


def get_lockdown_response(
    reason_code: str,
    incident_id: str,
    timestamp: Optional[str] = None,
) -> Dict[str, object]:
    """Standard internal FAILSAFE_LOCKDOWN payload."""
    ts = timestamp or _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    return {
        "status": "FAILSAFE_LOCKDOWN",
        "reason": reason_code,
        "incident_id": incident_id,
        "timestamp": ts,
        "notification_sent": True,
        "ticket_created": True,
        "review_deadline": "72h",
    }


class EncodingGateMetrics:
    """In-memory health metrics collector for Encoding Gate."""

    def __init__(self) -> None:
        self.total_inputs = 0
        self.unmeasurable_count = 0
        self.false_positive_count = 0
        self.lockdown_events: List[Dict[str, str]] = []

    def record_input(self, is_unmeasurable: bool, is_false_positive: bool = False) -> None:
        self.total_inputs += 1
        if is_unmeasurable:
            self.unmeasurable_count += 1
        if is_false_positive:
            self.false_positive_count += 1

    def record_lockdown(self, incident_id: str, timestamp: str) -> None:
        self.lockdown_events.append({"incident_id": incident_id, "timestamp": timestamp})

    def check_health(self) -> Dict[str, object]:
        fpr = self.false_positive_count / self.total_inputs if self.total_inputs else 0.0
        ur = self.unmeasurable_count / self.total_inputs if self.total_inputs else 0.0
        return {
            "false_positive_rate": fpr,
            "false_positive_threshold": 0.01,
            "false_positive_ok": fpr < 0.01,
            "unmeasurable_rate": ur,
            "total_inputs": self.total_inputs,
            "unmeasurable_count": self.unmeasurable_count,
            "lockdown_events_count": len(self.lockdown_events),
        }
