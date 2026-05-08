from __future__ import annotations

from typing import Any, Optional

from trace_verify.integrations.base import SOCConnector


class WazuhConnector(SOCConnector):
    CONNECTOR_NAME = "wazuh"

    def __init__(self, url: str = "", api_key: str = ""):
        self.url = url
        self.api_key = api_key
        self._client: Any = None

    def _get_client(self):
        if self._client is not None:
            return self._client
        try:
            import wazuh
            self._client = wazuh.Wazuh(
                url=self.url,
                api_key=self.api_key,
            )
        except ImportError:
            self._client = None
        except Exception:
            self._client = None
        return self._client

    def push_finding(self, finding: dict[str, Any]) -> str:
        client = self._get_client()
        if not client:
            return ""

        try:
            alert_data = {
                "title": f"trace-verify: {finding.get('rule_name', 'unknown')}",
                "description": finding.get("summary", ""),
                "level": self._confidence_to_level(finding.get("confidence", "low")),
                "tags": finding.get("tags", []) + ["trace-verify"],
                "raw_evidence": finding.get("raw_evidence", []),
                "source": "trace-verify",
            }
            result = client.alerts.create(**alert_data)
            return str(getattr(result, "id", ""))
        except Exception:
            return ""

    def search(self, query: str) -> list[dict[str, Any]]:
        client = self._get_client()
        if not client:
            return []
        try:
            results = client.alerts.search(query=query)
            return results if isinstance(results, list) else []
        except Exception:
            return []

    def test_connection(self) -> bool:
        client = self._get_client()
        if not client:
            return False
        try:
            client.info()
            return True
        except Exception:
            return False

    @staticmethod
    def _confidence_to_level(confidence: str) -> int:
        return {"high": 12, "medium": 8, "low": 5}.get(confidence, 5)
