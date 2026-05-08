from __future__ import annotations

from typing import Any

from trace_verify.ai.providers.base import AIProvider

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False


class OllamaProvider(AIProvider):
    PROVIDER_NAME = "ollama"

    def __init__(self, base_url: str = "http://localhost:11434", model: str = "llama3.2", **kwargs: Any):
        self.base_url = base_url.rstrip("/")
        self.model = model

    def check_available(self) -> bool:
        if not HAS_HTTPX:
            return False
        try:
            r = httpx.get(f"{self.base_url}/api/tags", timeout=5)
            return r.status_code == 200
        except Exception:
            return False

    def _chat(self, prompt: str, max_tokens: int = 512) -> str:
        if not HAS_HTTPX:
            return self._tag("httpx not installed.")
        try:
            r = httpx.post(
                f"{self.base_url}/api/chat",
                json={
                    "model": self.model,
                    "messages": [{"role": "user", "content": prompt}],
                    "options": {"temperature": 0.3, "num_predict": max_tokens},
                },
                timeout=60,
            )
            r.raise_for_status()
            lines = r.text.strip().split("\n")
            full = ""
            for line in lines:
                import json as j
                try:
                    data = j.loads(line)
                    full += data.get("message", {}).get("content", "")
                except Exception:
                    pass
            return self._tag(full.strip())
        except Exception as e:
            return self._tag(f"Error: {e}")

    def summarize(self, title: str, evidence_text: str, confidence: str) -> str:
        prompt = self._build_summary_prompt(title, evidence_text, confidence)
        return self._chat(prompt)

    def ask(self, question: str, context: str = "") -> str:
        prompt = f"{context}\n\n{question}" if context else question
        return self._chat(prompt, max_tokens=1024)
