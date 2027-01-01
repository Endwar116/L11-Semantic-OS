"""Zero-dependency LLM provider abstraction for L11 Semantic OS.

All HTTP providers use Python stdlib `urllib.request`, so L11 runs without
requiring `openai`, `anthropic`, or `httpx` packages. Every provider declares
its model `family` (e.g. "openai", "anthropic", "google", "local") to support
heterogeneous Multi-Model Councils and cross-family blind review.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple

from .models import ModelResponse


class ProviderError(RuntimeError):
    """Raised when an LLM provider call fails."""


@dataclass(frozen=True)
class ProviderIdentity:
    """Verified or unverified model-family identity derived by TrustedProviderRegistry (D-12)."""

    family: str
    verified: bool
    source: str  # "registry:endpoint+model" | "registry:endpoint" | "registry:model" | "unverified:..."
    model: str = ""
    endpoint_host: Optional[str] = None


class TrustedProviderRegistry:
    """Derives provider model `family` from trusted endpoint hosts (D-12).

    Strict verification policy:
      - `verified=True` is returned ONLY when:
          1. The exact endpoint host (`base_url`) is present in the trusted
             `endpoint_families` table AND does not contradict a known model
             prefix, OR
          2. The exact provider instance was explicitly registered via
             `register_provider(provider, family)` (intended for offline tests
             or operator-verified internal providers; `DEFAULT_PROVIDER_REGISTRY`
             contains NO pre-registered mocks).
      - Model-name-only matches (missing `base_url`) or untrusted / self-hosted
        proxy endpoints ALWAYS return `verified=False` (`unverified:*`).
      - Endpoint/model contradictions (e.g. `api.openai.com` with `claude-x`)
        ALWAYS return `verified=False`.
      - Self-reported `provider.family` strings are NEVER trusted as verified.
    """

    DEFAULT_ENDPOINT_FAMILIES: Dict[str, str] = {
        "api.openai.com": "openai",
        "api.anthropic.com": "anthropic",
        "generativelanguage.googleapis.com": "google",
        "aiplatform.googleapis.com": "google",
        "api.deepseek.com": "deepseek",
        "api.mistral.ai": "mistral",
        "api.x.ai": "xai",
        "api.cohere.com": "cohere",
        "api.cohere.ai": "cohere",
    }

    DEFAULT_MODEL_PREFIX_FAMILIES: Tuple[Tuple[str, str], ...] = (
        ("gpt-", "openai"),
        ("chatgpt-", "openai"),
        ("o1", "openai"),
        ("o3", "openai"),
        ("o4", "openai"),
        ("text-embedding-", "openai"),
        ("claude-", "anthropic"),
        ("gemini-", "google"),
        ("gemma-", "google"),
        ("deepseek-", "deepseek"),
        ("mistral-", "mistral"),
        ("mixtral-", "mistral"),
        ("codestral-", "mistral"),
        ("llama-", "meta"),
        ("meta-llama", "meta"),
        ("qwen", "alibaba"),
        ("grok-", "xai"),
        ("command-", "cohere"),
    )

    def __init__(
        self,
        *,
        endpoint_families: Optional[Dict[str, str]] = None,
        model_prefix_families: Optional[Tuple[Tuple[str, str], ...]] = None,
    ) -> None:
        self._endpoint_families: Dict[str, str] = {
            k.lower(): v.lower()
            for k, v in (endpoint_families or self.DEFAULT_ENDPOINT_FAMILIES).items()
        }
        self._model_prefix_families: Tuple[Tuple[str, str], ...] = tuple(
            (p.lower(), fam.lower())
            for p, fam in (model_prefix_families or self.DEFAULT_MODEL_PREFIX_FAMILIES)
        )
        # Explicit operator/test-registered provider instances: id(provider) -> (provider_ref, family)
        self._registered_providers: Dict[int, Tuple[Any, str]] = {}

    def register_provider(self, provider: Any, family: str) -> "TrustedProviderRegistry":
        """Explicitly register a specific provider instance (e.g. a MockProvider in tests)."""
        if isinstance(provider, str):
            raise TypeError("register_provider requires a provider object, not a bare string")
        fam = (family or "").strip().lower()
        if not fam:
            raise ValueError("family must be a non-empty string")
        self._registered_providers[id(provider)] = (provider, fam)
        return self

    @staticmethod
    def _validate_endpoint_url(base_url: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        """Validate `base_url` strictly and return `(host, rejection_reason)`.

        Requires `https` scheme and rejects backslashes (`\\`), `@` (userinfo),
        whitespace, or missing hostname so parser differentials cannot spoof a
        trusted endpoint host (D-12).
        """
        if not base_url:
            return None, None
        raw = str(base_url)
        if any(ch.isspace() for ch in raw) or "\\" in raw or "@" in raw:
            return None, "unverified:malformed_endpoint"
        parsed = urllib.parse.urlparse(raw)
        if parsed.username is not None or parsed.password is not None:
            return None, "unverified:malformed_endpoint"
        host = (parsed.hostname or "").lower()
        if not host:
            return None, "unverified:malformed_endpoint"
        try:
            port = parsed.port
        except ValueError:
            return None, "unverified:malformed_endpoint"
        if parsed.scheme.lower() != "https":
            return host, "unverified:non_https_endpoint"
        if port not in (None, 443):
            return host, "unverified:non_standard_port"
        return host, None

    @staticmethod
    def _extract_host(base_url: Optional[str]) -> Optional[str]:
        host, reason = TrustedProviderRegistry._validate_endpoint_url(base_url)
        if reason is not None:
            return None
        return host

    @staticmethod
    def _prefix_matches(candidate: str, prefix: str) -> bool:
        if prefix.endswith("-"):
            return candidate.startswith(prefix)
        return (
            candidate == prefix
            or candidate.startswith(prefix + "-")
            or candidate.startswith(prefix + ".")
            or candidate.startswith(prefix + "_")
        )

    def _lookup_model_family(self, model: str) -> Optional[str]:
        m = (model or "").strip().lower()
        candidates = [m]
        if "/" in m:
            candidates.append(m.split("/", 1)[1])
        for cand in candidates:
            for prefix, fam in self._model_prefix_families:
                if self._prefix_matches(cand, prefix):
                    return fam
        return None

    def resolve(
        self,
        provider_or_model: Any,
        *,
        base_url: Optional[str] = None,
        self_reported_family: Optional[str] = None,
    ) -> ProviderIdentity:
        """Resolve canonical family and verification status for a provider or model."""
        if isinstance(provider_or_model, str):
            model = provider_or_model
            url = base_url
            reported = (self_reported_family or "").strip().lower()
            explicit_entry = None
        else:
            model = str(getattr(provider_or_model, "model", "") or "")
            url = base_url or getattr(provider_or_model, "base_url", None)
            reported = str(self_reported_family or getattr(provider_or_model, "family", "") or "").strip().lower()
            entry = self._registered_providers.get(id(provider_or_model))
            explicit_entry = entry[1] if (entry is not None and entry[0] is provider_or_model) else None

        host, url_rejection = self._validate_endpoint_url(url)
        ep_fam = self._endpoint_families.get(host) if (host and url_rejection is None) else None
        model_fam = self._lookup_model_family(model)

        if explicit_entry is not None:
            if url_rejection is not None:
                return ProviderIdentity(
                    family=explicit_entry,
                    verified=False,
                    source=url_rejection,
                    model=model,
                    endpoint_host=host,
                )
            if ep_fam and ep_fam != explicit_entry:
                return ProviderIdentity(
                    family=ep_fam,
                    verified=False,
                    source="unverified:endpoint_explicit_conflict",
                    model=model,
                    endpoint_host=host,
                )
            return ProviderIdentity(
                family=explicit_entry,
                verified=True,
                source="registry:explicit_provider",
                model=model,
                endpoint_host=host,
            )

        if url_rejection is not None:
            return ProviderIdentity(
                family=model_fam or reported or "unknown",
                verified=False,
                source=url_rejection,
                model=model,
                endpoint_host=host,
            )

        if ep_fam and model_fam:
            if ep_fam != model_fam:
                return ProviderIdentity(
                    family=ep_fam,
                    verified=False,
                    source="unverified:endpoint_model_conflict",
                    model=model,
                    endpoint_host=host,
                )
            return ProviderIdentity(
                family=ep_fam,
                verified=True,
                source="registry:endpoint+model",
                model=model,
                endpoint_host=host,
            )
        if ep_fam:
            return ProviderIdentity(
                family=ep_fam,
                verified=True,
                source="registry:endpoint",
                model=model,
                endpoint_host=host,
            )
        if host:
            return ProviderIdentity(
                family=model_fam or reported or "unknown",
                verified=False,
                source="unverified:untrusted_endpoint",
                model=model,
                endpoint_host=host,
            )
        if model_fam:
            return ProviderIdentity(
                family=model_fam,
                verified=False,
                source="unverified:model_only_no_trusted_endpoint",
                model=model,
                endpoint_host=None,
            )
        return ProviderIdentity(
            family=reported or "unknown",
            verified=False,
            source="unverified:self_reported",
            model=model,
            endpoint_host=None,
        )


DEFAULT_PROVIDER_REGISTRY = TrustedProviderRegistry()


class BaseProvider(ABC):
    """Abstract base class for all L11 model providers."""

    model: str
    family: str
    is_simulated: bool = False

    @abstractmethod
    def generate(
        self,
        prompt: str,
        *,
        system: str = "",
        json_mode: bool = False,
        max_tokens: int = 1024,
        temperature: float = 0.2,
        timeout_s: float = 60.0,
    ) -> ModelResponse:
        """Execute a single completion request (no hidden retries)."""


def _http_post_json(
    url: str,
    headers: Dict[str, str],
    payload: Dict[str, Any],
    timeout_s: float,
) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:500]
        raise ProviderError(f"HTTP {exc.code} from {url}: {body}") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise ProviderError(f"Transport/parse error from {url}: {exc}") from exc


class OpenAICompatibleProvider(BaseProvider):
    """Provider for OpenAI or any OpenAI-compatible Chat Completions endpoint."""

    def __init__(
        self,
        model: str = "gpt-4o-mini",
        *,
        family: str = "openai",
        api_key: Optional[str] = None,
        api_key_env: str = "OPENAI_API_KEY",
        base_url: str = "https://api.openai.com/v1",
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.model = model
        self.family = family
        self._api_key = api_key
        self._api_key_env = api_key_env
        self.base_url = base_url.rstrip("/")
        self.extra_headers = dict(extra_headers or {})

    def _resolve_key(self) -> str:
        key = self._api_key or os.getenv(self._api_key_env, "")
        if not key:
            raise ProviderError(f"Missing API key ({self._api_key_env})")
        return key

    def generate(
        self,
        prompt: str,
        *,
        system: str = "",
        json_mode: bool = False,
        max_tokens: int = 1024,
        temperature: float = 0.2,
        timeout_s: float = 60.0,
    ) -> ModelResponse:
        t0 = time.perf_counter()
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        headers = {
            "Authorization": f"Bearer {self._resolve_key()}",
            "Content-Type": "application/json",
            **self.extra_headers,
        }
        raw = _http_post_json(f"{self.base_url}/chat/completions", headers, payload, timeout_s)
        try:
            text = raw["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"Malformed OpenAI-compatible response: {raw}") from exc

        usage = raw.get("usage") or {}
        return ModelResponse(
            text=text,
            model=self.model,
            family=self.family,
            prompt_tokens=int(usage.get("prompt_tokens", 0)),
            completion_tokens=int(usage.get("completion_tokens", 0)),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            raw=raw,
        )


class OpenAIProvider(OpenAICompatibleProvider):
    """Official OpenAI Chat Completions provider."""

    def __init__(self, model: str = "gpt-4o", api_key: Optional[str] = None) -> None:
        super().__init__(
            model=model,
            family="openai",
            api_key=api_key,
            api_key_env="OPENAI_API_KEY",
            base_url="https://api.openai.com/v1",
        )


class AnthropicProvider(BaseProvider):
    """Official Anthropic Messages API provider (stdlib HTTP)."""

    def __init__(
        self,
        model: str = "claude-3-5-sonnet-20241022",
        *,
        api_key: Optional[str] = None,
        base_url: str = "https://api.anthropic.com/v1",
        anthropic_version: str = "2023-06-01",
    ) -> None:
        self.model = model
        self.family = "anthropic"
        self._api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.anthropic_version = anthropic_version

    def generate(
        self,
        prompt: str,
        *,
        system: str = "",
        json_mode: bool = False,
        max_tokens: int = 1024,
        temperature: float = 0.2,
        timeout_s: float = 60.0,
    ) -> ModelResponse:
        t0 = time.perf_counter()
        key = self._api_key or os.getenv("ANTHROPIC_API_KEY", "")
        if not key:
            raise ProviderError("Missing API key (ANTHROPIC_API_KEY)")

        sys_text = system
        if json_mode:
            sys_text = (sys_text + "\nReturn ONLY valid JSON.").strip()

        payload: Dict[str, Any] = {
            "model": self.model,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": [{"role": "user", "content": prompt}],
        }
        if sys_text:
            payload["system"] = sys_text

        headers = {
            "x-api-key": key,
            "anthropic-version": self.anthropic_version,
            "Content-Type": "application/json",
        }
        raw = _http_post_json(f"{self.base_url}/messages", headers, payload, timeout_s)
        blocks = raw.get("content") or []
        text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        usage = raw.get("usage") or {}
        return ModelResponse(
            text=text,
            model=self.model,
            family=self.family,
            prompt_tokens=int(usage.get("input_tokens", 0)),
            completion_tokens=int(usage.get("output_tokens", 0)),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            raw=raw,
        )


class GeminiProvider(BaseProvider):
    """Google Gemini REST API provider (stdlib HTTP)."""

    def __init__(
        self,
        model: str = "gemini-2.0-flash",
        *,
        api_key: Optional[str] = None,
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
    ) -> None:
        self.model = model
        self.family = "google"
        self._api_key = api_key
        self.base_url = base_url.rstrip("/")

    def generate(
        self,
        prompt: str,
        *,
        system: str = "",
        json_mode: bool = False,
        max_tokens: int = 1024,
        temperature: float = 0.2,
        timeout_s: float = 60.0,
    ) -> ModelResponse:
        t0 = time.perf_counter()
        key = self._api_key or os.getenv("GEMINI_API_KEY", "")
        if not key:
            raise ProviderError("Missing API key (GEMINI_API_KEY)")

        gen_cfg: Dict[str, Any] = {
            "maxOutputTokens": max_tokens,
            "temperature": temperature,
        }
        if json_mode:
            gen_cfg["responseMimeType"] = "application/json"

        payload: Dict[str, Any] = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": gen_cfg,
        }
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}

        url = f"{self.base_url}/models/{self.model}:generateContent?key={key}"
        raw = _http_post_json(url, {"Content-Type": "application/json"}, payload, timeout_s)
        try:
            parts = raw["candidates"][0]["content"]["parts"]
            text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"Malformed Gemini response: {raw}") from exc

        usage = raw.get("usageMetadata") or {}
        return ModelResponse(
            text=text,
            model=self.model,
            family=self.family,
            prompt_tokens=int(usage.get("promptTokenCount", 0)),
            completion_tokens=int(usage.get("candidatesTokenCount", 0)),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            raw=raw,
        )


class CallableProvider(BaseProvider):
    """Wrap any Python callable `(prompt, system, json_mode) -> str` as a provider."""

    is_simulated: bool = True

    def __init__(
        self,
        fn: Callable[[str, str, bool], str],
        *,
        model: str = "callable-model",
        family: str = "custom",
    ) -> None:
        self._fn = fn
        self.model = model
        self.family = family

    def generate(
        self,
        prompt: str,
        *,
        system: str = "",
        json_mode: bool = False,
        max_tokens: int = 1024,
        temperature: float = 0.2,
        timeout_s: float = 60.0,
    ) -> ModelResponse:
        t0 = time.perf_counter()
        text = self._fn(prompt, system, json_mode)
        return ModelResponse(
            text=text,
            model=self.model,
            family=self.family,
            prompt_tokens=max(1, len(prompt) // 4),
            completion_tokens=max(1, len(text) // 4),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )


class MockProvider(BaseProvider):
    """Deterministic offline provider for unit tests, demos, and replay."""

    is_simulated: bool = True

    def __init__(
        self,
        *,
        model: str = "mock-llm",
        family: str = "mock",
        responder: Optional[Callable[[str, str, bool], str]] = None,
        static_response: Optional[str] = None,
    ) -> None:
        self.model = model
        self.family = family
        self._responder = responder
        self._static_response = static_response
        self.calls: list[Dict[str, Any]] = []

    def generate(
        self,
        prompt: str,
        *,
        system: str = "",
        json_mode: bool = False,
        max_tokens: int = 1024,
        temperature: float = 0.2,
        timeout_s: float = 60.0,
    ) -> ModelResponse:
        t0 = time.perf_counter()
        self.calls.append({"prompt": prompt, "system": system, "json_mode": json_mode})
        if self._responder is not None:
            text = self._responder(prompt, system, json_mode)
        elif self._static_response is not None:
            text = self._static_response
        elif json_mode:
            text = json.dumps({"status": "ok", "model": self.model})
        else:
            snippet = prompt.strip().splitlines()[0][:120] if prompt.strip() else ""
            text = f"[{self.model}] Response to: {snippet}"

        return ModelResponse(
            text=text,
            model=self.model,
            family=self.family,
            prompt_tokens=max(1, (len(prompt) + len(system)) // 4),
            completion_tokens=max(1, len(text) // 4),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
