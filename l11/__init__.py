"""L11 Semantic OS — Pure-Python Runtime (zero n8n, stdlib-only).

Runs 100% standalone or composed dynamically with BRSCP via `runtime.attach()`.
Includes built-in frozen SIC-JS 4.1 (`SICJS-4.1-FR-002`) hash-chained ledger support.
"""

from .council import CouncilMember, DEFAULT_ROLE_PROMPTS, MultiModelCouncil
from .encoding_gate import (
    EncodingGateMetrics,
    EncodingUnmeasurableReason,
    check_encoding,
    is_encoding_unmeasurable,
)
from .hooks import L11Plugin
from .intent import IntentParser, heuristic_parse_intent
from .models import (
    CircuitBreakerResult,
    CouncilResult,
    EncodingCheckResult,
    EntropyProvider,
    EntropyResult,
    GateDecision,
    IntentTree,
    ModelResponse,
    RouteMode,
    RunContext,
    RunRequest,
    RunResult,
    RunStatus,
    SafetyLevel,
    ZlibEntropyEstimate,
)
from .providers import (
    AnthropicProvider,
    BaseProvider,
    CallableProvider,
    GeminiProvider,
    MockProvider,
    OpenAICompatibleProvider,
    OpenAIProvider,
    ProviderError,
)
from .runtime import L11Config, L11Runtime
from .sic_kernel import S_STAR, SICConfig, SICKernel
from .sicjs_chain import SICJSChainLedger

__version__ = "2.0.0"

__all__ = [
    "__version__",
    "S_STAR",
    "AnthropicProvider",
    "BaseProvider",
    "CallableProvider",
    "CircuitBreakerResult",
    "CouncilMember",
    "CouncilResult",
    "DEFAULT_ROLE_PROMPTS",
    "EncodingCheckResult",
    "EncodingGateMetrics",
    "EncodingUnmeasurableReason",
    "EntropyProvider",
    "EntropyResult",
    "GateDecision",
    "GeminiProvider",
    "IntentParser",
    "IntentTree",
    "L11Config",
    "L11Plugin",
    "L11Runtime",
    "MockProvider",
    "ModelResponse",
    "MultiModelCouncil",
    "OpenAICompatibleProvider",
    "OpenAIProvider",
    "ProviderError",
    "RouteMode",
    "RunContext",
    "RunRequest",
    "RunResult",
    "RunStatus",
    "SICConfig",
    "SICJSChainLedger",
    "SICKernel",
    "SafetyLevel",
    "ZlibEntropyEstimate",
    "check_encoding",
    "heuristic_parse_intent",
    "is_encoding_unmeasurable",
]
