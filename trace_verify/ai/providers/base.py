from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class AIProvider(ABC):
    PROVIDER_NAME: str = ""

    @abstractmethod
    def summarize(self, title: str, evidence_text: str, confidence: str) -> str:
        ...

    @abstractmethod
    def ask(self, question: str, context: str = "") -> str:
        ...

    @abstractmethod
    def check_available(self) -> bool:
        ...

    def name(self) -> str:
        return self.PROVIDER_NAME

    def _tag(self, text: str) -> str:
        return f"[ai:{self.PROVIDER_NAME}] {text}"

    @staticmethod
    def _build_summary_prompt(title: str, evidence_text: str, confidence: str) -> str:
        return (
            f"Summarize this security finding for a SOC analyst.\n"
            f"Rule: {title}\n"
            f"Confidence: {confidence}\n"
            f"Evidence:\n{evidence_text}\n\n"
            f"Provide a concise summary of what happened, the key indicators, and suggested next steps."
        )
