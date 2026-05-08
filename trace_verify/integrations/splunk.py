from __future__ import annotations

import json
from typing import Any, Optional

from trace_verify.integrations.base import SOCConnector


class SplunkConnector(SOCConnector):
    CONNECTOR_NAME = "splunk"

    def __init__(
        self,
        host: str = "localhost",
        port: int = 8089,
        username: str = "",
        password: str = "",
    ):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self._service: Any = None

    def _get_service(self):
        if self._service is not None:
            return self._service
        try:
            import splunklib.client as client
            self._service = client.connect(
                host=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
            )
        except Exception:
            self._service = None
        return self._service

    def push_finding(self, finding: dict[str, Any]) -> str:
        service = self._get_service()
        if not service:
            return ""

        try:
            index = service.indexes.get("trace-verify")
            if not index:
                index = service.indexes.create("trace-verify")

            event_data = json.dumps({
                "sourcetype": "trace-verify:finding",
                "event": {
                    "rule_name": finding.get("rule_name", ""),
                    "confidence": finding.get("confidence", ""),
                    "mitre_id": finding.get("mitre_id"),
                    "summary": finding.get("summary", ""),
                    "ai_summary": finding.get("ai_summary"),
                    "tags": finding.get("tags", []),
                    "raw_evidence": finding.get("raw_evidence", []),
                    "source": "trace-verify",
                    "trigger_id": finding.get("id", ""),
                },
            })

            result = index.submit(event_data, sourcetype="trace-verify:finding")
            return str(getattr(result, "id", ""))
        except Exception:
            return ""

    def search(self, query: str) -> list[dict[str, Any]]:
        service = self._get_service()
        if not service:
            return []

        try:
            import splunklib.results as results

            search_query = f"search index=trace-verify {query} | head 100"
            job = service.jobs.create(search_query)
            while not job.is_done():
                import time
                time.sleep(0.5)

            reader = results.ResultsReader(job.results())
            output = []
            for item in reader:
                if isinstance(item, dict):
                    output.append(item)
            return output
        except Exception:
            return []

    def test_connection(self) -> bool:
        service = self._get_service()
        if not service:
            return False
        try:
            service.apps.list()
            return True
        except Exception:
            return False
