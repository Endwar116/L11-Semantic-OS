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
import urllib.request
from abc import ABC, abstractmethod
from typing import Any, Callable, Dict, Optional

from .models import ModelResponse


class ProviderError(RuntimeError):
    """Raised when an LLM provider call fails."""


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
