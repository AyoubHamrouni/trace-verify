from __future__ import annotations

from typing import Any, Optional

from trace_verify.integrations.base import SOCConnector


class ElasticConnector(SOCConnector):
    CONNECTOR_NAME = "elastic"

    def __init__(
        self,
        hosts: Optional[list[str]] = None,
        api_key: str = "",
        indices: Optional[list[str]] = None,
    ):
        self.hosts = hosts or ["http://localhost:9200"]
        self.api_key = api_key
        self.indices = indices or ["logs-*"]
        self._client: Any = None

    def _get_client(self):
        if self._client is not None:
            return self._client
        try:
            from elasticsearch import Elasticsearch
            kwargs: dict[str, Any] = {"hosts": self.hosts}
            if self.api_key:
                kwargs["api_key"] = self.api_key
            self._client = Elasticsearch(**kwargs)
        except ImportError:
            self._client = None
        return self._client

    def push_finding(self, finding: dict[str, Any]) -> str:
        client = self._get_client()
        if not client:
            return ""

        index = self.indices[0] if self.indices else "trace-verify-findings"

        doc = {
            "@timestamp": finding.get("timeline_start", ""),
            "rule_name": finding.get("rule_name", ""),
            "confidence": finding.get("confidence", ""),
            "mitre_id": finding.get("mitre_id"),
            "summary": finding.get("summary", ""),
            "ai_summary": finding.get("ai_summary"),
            "tags": finding.get("tags", []),
            "raw_evidence": finding.get("raw_evidence", []),
            "event_count": len(finding.get("events", [])),
            "source": "trace-verify",
            "trigger_id": finding.get("id", ""),
        }

        try:
            result = client.index(index=index, body=doc)
            return result.get("_id", "")
        except Exception:
            return ""

    def search(self, query: str) -> list[dict[str, Any]]:
        client = self._get_client()
        if not client:
            return []
        try:
            body = {
                "query": {
                    "query_string": {
                        "query": query,
                        "default_operator": "AND",
                    }
                }
            }
            result = client.search(index=self.indices, body=body)
            hits = result.get("hits", {}).get("hits", [])
            return [h["_source"] for h in hits]
        except Exception:
            return []

    def test_connection(self) -> bool:
        client = self._get_client()
        if not client:
            return False
        try:
            return client.ping()
        except Exception:
            return False
