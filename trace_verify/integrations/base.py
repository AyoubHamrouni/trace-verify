from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class SOCConnector(ABC):
    CONNECTOR_NAME: str = ""

    @abstractmethod
    def push_finding(self, finding: dict[str, Any]) -> str:
        ...

    @abstractmethod
    def search(self, query: str) -> list[dict[str, Any]]:
        ...

    @abstractmethod
    def test_connection(self) -> bool:
        ...

    def name(self) -> str:
        return self.CONNECTOR_NAME
