from __future__ import annotations

from typing import Any

from trace_verify.ai.providers.base import AIProvider

try:
    import anthropic
    HAS_ANTHROPIC = True
except ImportError:
    HAS_ANTHROPIC = False


class AnthropicProvider(AIProvider):
    PROVIDER_NAME = "anthropic"

    def __init__(self, api_key: str, model: str = "claude-opus-4-20250514", **kwargs: Any):
        self.api_key = api_key
        self.model = model
        self._client = None

    def _client_instance(self):
        if self._client is None:
            self._client = anthropic.Anthropic(api_key=self.api_key)
        return self._client

    def check_available(self) -> bool:
        if not HAS_ANTHROPIC:
            return False
        try:
            self._client_instance().models.list()
            return True
        except Exception:
            return False

    def summarize(self, title: str, evidence_text: str, confidence: str) -> str:
        if not HAS_ANTHROPIC:
            return self._tag("Anthropic SDK not installed. Install with: pip install anthropic")
        try:
            prompt = self._build_summary_prompt(title, evidence_text, confidence)
            resp = self._client_instance().messages.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=512,
                temperature=0.3,
            )
            return self._tag(resp.content[0].text.strip())
        except Exception as e:
            return self._tag(f"Error: {e}")

    def ask(self, question: str, context: str = "") -> str:
        if not HAS_ANTHROPIC:
            return self._tag("Anthropic SDK not installed.")
        try:
            messages = []
            if context:
                messages.append({"role": "user", "content": f"Context for analysis:\n{context}\n\nQuestion: {question}"})
            else:
                messages.append({"role": "user", "content": question})
            resp = self._client_instance().messages.create(
                model=self.model,
                messages=messages,
                max_tokens=1024,
                temperature=0.3,
            )
            return self._tag(resp.content[0].text.strip())
        except Exception as e:
            return self._tag(f"Error: {e}")
