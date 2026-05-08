from __future__ import annotations

from typing import Any

from trace_verify.ai.providers.base import AIProvider

try:
    import openai
    HAS_OPENAI = True
except ImportError:
    HAS_OPENAI = False


class OpenAICCompatProvider(AIProvider):
    PROVIDER_NAME = "openai_compat"

    def __init__(self, api_key: str, base_url: str, model: str = "gpt-4o", **kwargs: Any):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._client = None

    def _client_instance(self):
        if self._client is None:
            self._client = openai.OpenAI(api_key=self.api_key, base_url=self.base_url)
        return self._client

    def check_available(self) -> bool:
        if not HAS_OPENAI:
            return False
        try:
            self._client_instance().models.list()
            return True
        except Exception:
            return False

    def summarize(self, title: str, evidence_text: str, confidence: str) -> str:
        if not HAS_OPENAI:
            return self._tag("OpenAI SDK not installed (required for OpenAI-compatible APIs).")
        try:
            prompt = self._build_summary_prompt(title, evidence_text, confidence)
            resp = self._client_instance().chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.3,
                max_tokens=512,
            )
            return self._tag(resp.choices[0].message.content.strip())
        except Exception as e:
            return self._tag(f"Error: {e}")

    def ask(self, question: str, context: str = "") -> str:
        if not HAS_OPENAI:
            return self._tag("OpenAI SDK not installed.")
        try:
            messages = []
            if context:
                messages.append({"role": "system", "content": f"Context:\n{context}"})
            messages.append({"role": "user", "content": question})
            resp = self._client_instance().chat.completions.create(
                model=self.model,
                messages=messages,
                temperature=0.3,
                max_tokens=1024,
            )
            return self._tag(resp.choices[0].message.content.strip())
        except Exception as e:
            return self._tag(f"Error: {e}")
