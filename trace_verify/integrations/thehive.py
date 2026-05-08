from __future__ import annotations

from typing import Any, Optional

from trace_verify.integrations.base import SOCConnector


class TheHiveConnector(SOCConnector):
    CONNECTOR_NAME = "thehive"

    def __init__(
        self,
        url: str = "",
        api_key: str = "",
        create_case: bool = True,
        severity_map: Optional[dict[str, int]] = None,
    ):
        self.url = url
        self.api_key = api_key
        self.create_case = create_case
        self.severity_map = severity_map or {"high": 3, "medium": 2, "low": 1}
        self._client: Any = None

    def _get_client(self):
        if self._client is not None:
            return self._client
        try:
            from thehive4py import TheHiveClient
            self._client = TheHiveClient(self.url, self.api_key)
        except ImportError:
            self._client = None
        return self._client

    def push_finding(self, finding: dict[str, Any]) -> str:
        client = self._get_client()
        if not client:
            return ""

        severity = self.severity_map.get(finding.get("confidence", "low"), 1)
        tags = finding.get("tags", [])
        raw_evidence = finding.get("raw_evidence", [])

        alert_data = {
            "title": f"trace-verify: {finding.get('rule_name', 'unknown')}",
            "description": finding.get("summary", ""),
            "severity": severity,
            "tags": tags + ["trace-verify"],
            "type": "trace-verify",
            "source": "trace-verify",
            "sourceRef": finding.get("id", ""),
            "observables": self._build_observables(finding),
            "artifacts": raw_evidence[:20],
        }

        try:
            alert = client.alert.create(**alert_data)
            alert_id = alert.get("id", "")
            if self.create_case and alert_id:
                client.alert.promote_to_case(alert_id)
            return alert_id
        except Exception:
            return ""

    def search(self, query: str) -> list[dict[str, Any]]:
        client = self._get_client()
        if not client:
            return []
        try:
            results = client.alert.search(query=query)
            return results if isinstance(results, list) else []
        except Exception:
            return []

    def test_connection(self) -> bool:
        client = self._get_client()
        if not client:
            return False
        try:
            client.alert.find()
            return True
        except Exception:
            return False

    @staticmethod
    def _build_observables(finding: dict[str, Any]) -> list[dict[str, Any]]:
        observables = []
        for event in finding.get("events", []):
            if event.get("src_ip"):
                observables.append({
                    "dataType": "ip",
                    "data": event["src_ip"],
                })
            if event.get("domain"):
                observables.append({
                    "dataType": "domain",
                    "data": event["domain"],
                })
            if event.get("hash_value"):
                observables.append({
                    "dataType": "hash",
                    "data": event["hash_value"],
                })
        return observables
