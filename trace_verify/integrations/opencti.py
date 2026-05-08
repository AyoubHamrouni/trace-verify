from __future__ import annotations

from typing import Any, Optional

from trace_verify.integrations.base import SOCConnector


class OpenCTIConnector(SOCConnector):
    CONNECTOR_NAME = "opencti"

    def __init__(self, url: str = "", api_key: str = ""):
        self.url = url
        self.api_key = api_key
        self._client: Any = None

    def _get_client(self):
        if self._client is not None:
            return self._client
        try:
            from pycti import OpenCTIApiClient
            self._client = OpenCTIApiClient(self.url, self.api_key)
        except Exception:
            self._client = None
        return self._client

    def push_finding(self, finding: dict[str, Any]) -> str:
        client = self._get_client()
        if not client:
            return ""

        try:
            report = client.report.create(
                name=f"trace-verify: {finding.get('rule_name', 'unknown')}",
                description=finding.get("summary", ""),
                report_class="Threat Report",
                tags=finding.get("tags", []) + ["trace-verify"],
            )
            report_id = report.get("id", "")

            for event in finding.get("events", []):
                if event.get("src_ip"):
                    try:
                        client.stix_cyber_observable.create(
                            observable_data={
                                "type": "IPv4-Addr",
                                "value": event["src_ip"],
                            },
                        )
                    except Exception:
                        pass
                if event.get("domain"):
                    try:
                        client.stix_cyber_observable.create(
                            observable_data={
                                "type": "Domain-Name",
                                "value": event["domain"],
                            },
                        )
                    except Exception:
                        pass
                if event.get("hash_value"):
                    try:
                        client.stix_cyber_observable.create(
                            observable_data={
                                "type": "File",
                                "hashes": {"SHA-256": event["hash_value"]},
                            },
                        )
                    except Exception:
                        pass

            return report_id
        except Exception:
            return ""

    def search(self, query: str) -> list[dict[str, Any]]:
        client = self._get_client()
        if not client:
            return []
        try:
            results = client.report.list(search=query)
            return results if isinstance(results, list) else []
        except Exception:
            return []

    def test_connection(self) -> bool:
        client = self._get_client()
        if not client:
            return False
        try:
            client.health.check()
            return True
        except Exception:
            return False
