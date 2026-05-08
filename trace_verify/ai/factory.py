from __future__ import annotations

from typing import Any, Optional

from trace_verify.ai.providers.base import AIProvider

_PROVIDER_MAP: dict[str, type[AIProvider]] = {}


def register_provider(name: str, cls: type[AIProvider]) -> None:
    _PROVIDER_MAP[name] = cls


def create_provider(config: dict[str, Any]) -> Optional[AIProvider]:
    enabled = config.get("enabled", False)
    if not enabled:
        return None

    provider_name = config.get("provider", "").lower()
    api_key = config.get("api_key") or ""
    model = config.get("model", "")
    base_url = config.get("base_url")
    temperature = config.get("temperature", 0.3)
    max_tokens = config.get("max_tokens", 2048)

    if not provider_name:
        return None

    provider_cls = _PROVIDER_MAP.get(provider_name)
    if not provider_cls:
        return None

    kwargs: dict[str, Any] = {"model": model, "temperature": temperature, "max_tokens": max_tokens}

    if provider_name in ("openai", "openai_compat", "anthropic", "gemini"):
        kwargs["api_key"] = api_key

    if provider_name == "openai_compat":
        kwargs["base_url"] = base_url or "https://api.openai.com/v1"

    if provider_name == "ollama":
        kwargs["base_url"] = base_url or "http://localhost:11434"

    if provider_name == "gemini":
        kwargs["api_key"] = api_key

    try:
        return provider_cls(**kwargs)
    except Exception:
        return None


def get_available_providers() -> dict[str, str]:
    return {name: cls.PROVIDER_NAME for name, cls in _PROVIDER_MAP.items()}


def _auto_register():
    from trace_verify.ai.providers.openai_provider import OpenAIProvider
    from trace_verify.ai.providers.anthropic_provider import AnthropicProvider
    from trace_verify.ai.providers.gemini_provider import GeminiProvider
    from trace_verify.ai.providers.ollama_provider import OllamaProvider
    from trace_verify.ai.providers.openai_compat_provider import OpenAICCompatProvider

    register_provider("openai", OpenAIProvider)
    register_provider("anthropic", AnthropicProvider)
    register_provider("gemini", GeminiProvider)
    register_provider("ollama", OllamaProvider)
    register_provider("openai_compat", OpenAICCompatProvider)


_auto_register()
