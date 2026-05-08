from unittest.mock import MagicMock, patch

from trace_verify.ai.factory import create_provider, get_available_providers
from trace_verify.ai.providers.base import AIProvider


def test_factory_returns_none_when_disabled():
    provider = create_provider({"enabled": False})
    assert provider is None


def test_factory_returns_none_for_unknown_provider():
    provider = create_provider({"enabled": True, "provider": "nonexistent"})
    assert provider is None


def test_available_providers_are_registered():
    providers = get_available_providers()
    assert "openai" in providers
    assert "anthropic" in providers
    assert "gemini" in providers
    assert "ollama" in providers
    assert "openai_compat" in providers


def test_factory_creates_openai_provider():
    provider = create_provider({
        "enabled": True, "provider": "openai",
        "api_key": "sk-test", "model": "gpt-4o",
    })
    assert provider is not None
    assert provider.name() == "openai"


def test_factory_creates_ollama_provider():
    provider = create_provider({
        "enabled": True, "provider": "ollama",
        "base_url": "http://localhost:11434", "model": "llama3.2",
    })
    assert provider is not None
    assert provider.name() == "ollama"


def test_factory_creates_openai_compat_provider():
    provider = create_provider({
        "enabled": True, "provider": "openai_compat",
        "api_key": "sk-test", "base_url": "https://api.kimi.ai",
        "model": "kimi",
    })
    assert provider is not None
    assert provider.name() == "openai_compat"


def test_factory_creates_anthropic_provider():
    provider = create_provider({
        "enabled": True, "provider": "anthropic",
        "api_key": "sk-ant-test", "model": "claude-opus-4-20250514",
    })
    assert provider is not None
    assert provider.name() == "anthropic"


def test_factory_creates_gemini_provider():
    provider = create_provider({
        "enabled": True, "provider": "gemini",
        "api_key": "AIza-test", "model": "gemini-3-pro",
    })
    assert provider is not None
    assert provider.name() == "gemini"


def test_base_provider_tagging():
    class TestProvider(AIProvider):
        PROVIDER_NAME = "test"
        def summarize(self, title, evidence, confidence): return "sum"
        def ask(self, question, context=""): return "ans"
        def check_available(self): return True

    p = TestProvider()
    assert p._tag("hello") == "[ai:test] hello"


def test_base_summary_prompt():
    class TestProvider(AIProvider):
        PROVIDER_NAME = "test"
        def summarize(self, title, evidence, confidence): return "sum"
        def ask(self, question, context=""): return "ans"
        def check_available(self): return True

    p = TestProvider()
    prompt = p._build_summary_prompt("brute_force", "Failed password", "high")
    assert "brute_force" in prompt
    assert "Failed password" in prompt
    assert "high" in prompt


def test_openai_check_available_returns_false_with_no_sdk():
    provider = create_provider({
        "enabled": True, "provider": "openai",
        "api_key": "sk-test", "model": "gpt-4o",
    })
    assert provider is not None
    from trace_verify.ai.providers.openai_provider import HAS_OPENAI
    if not HAS_OPENAI:
        assert not provider.check_available()


def test_ollama_check_available_returns_false_with_no_sdk():
    provider = create_provider({
        "enabled": True, "provider": "ollama",
        "base_url": "http://localhost:11434", "model": "llama3.2",
    })
    assert provider is not None
    from trace_verify.ai.providers.ollama_provider import HAS_HTTPX
    if not HAS_HTTPX:
        assert not provider.check_available()


def test_openai_summarize_handles_error_gracefully():
    provider = create_provider({
        "enabled": True, "provider": "openai",
        "api_key": "sk-test-bad", "model": "gpt-4o",
    })
    assert provider is not None
    from trace_verify.ai.providers.openai_provider import HAS_OPENAI
    if HAS_OPENAI:
        result = provider.summarize("test", "evidence", "high")
        assert result.startswith("[ai:openai] Error") or result.startswith("[ai:openai]")
