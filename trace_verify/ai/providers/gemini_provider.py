from __future__ import annotations

from typing import Any

from trace_verify.ai.providers.base import AIProvider

try:
    import google.generativeai as genai
    HAS_GEMINI = True
except ImportError:
    HAS_GEMINI = False


class GeminiProvider(AIProvider):
    PROVIDER_NAME = "gemini"

    def __init__(self, api_key: str, model: str = "gemini-3-pro", **kwargs: Any):
        self.api_key = api_key
        self.model = model
        self._configured = False

    def _ensure_configured(self):
        if not self._configured:
            genai.configure(api_key=self.api_key)
            self._configured = True

    def check_available(self) -> bool:
        if not HAS_GEMINI:
            return False
        try:
            self._ensure_configured()
            genai.list_models()
            return True
        except Exception:
            return False

    def summarize(self, title: str, evidence_text: str, confidence: str) -> str:
        if not HAS_GEMINI:
            return self._tag("Gemini SDK not installed. Install with: pip install google-generativeai")
        try:
            self._ensure_configured()
            model = genai.GenerativeModel(self.model)
            prompt = self._build_summary_prompt(title, evidence_text, confidence)
            resp = model.generate_content(prompt, generation_config={"temperature": 0.3, "max_output_tokens": 512})
            return self._tag(resp.text.strip())
        except Exception as e:
            return self._tag(f"Error: {e}")

    def ask(self, question: str, context: str = "") -> str:
        if not HAS_GEMINI:
            return self._tag("Gemini SDK not installed.")
        try:
            self._ensure_configured()
            model = genai.GenerativeModel(self.model)
            prompt = f"{context}\n\n{question}" if context else question
            resp = model.generate_content(prompt, generation_config={"temperature": 0.3, "max_output_tokens": 1024})
            return self._tag(resp.text.strip())
        except Exception as e:
            return self._tag(f"Error: {e}")
