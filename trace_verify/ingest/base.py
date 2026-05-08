from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterator, Optional

from trace_verify.normalize.schema import NormalizedEvent


class LogParser(ABC):
    name: str = ""

    @abstractmethod
    def parse(self, filepath: str) -> Iterator[NormalizedEvent]:
        ...

    def can_parse(self, filepath: str) -> bool:
        return False

    def _default_event(self, raw: str, **kwargs) -> NormalizedEvent:
        return NormalizedEvent(
            source=self.name,
            raw=raw,
            **kwargs,
        )
