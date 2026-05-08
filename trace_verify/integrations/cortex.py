from __future__ import annotations

from typing import Any, Optional

from trace_verify.integrations.base import SOCConnector


class CortexConnector(SOCConnector):
    CONNECTOR_NAME = "cortex"

    def __init__(
        self,
        url: str = "",
        api_key: str = "",
    ):
        self.url = url
        self.api_key = api_key
        self._client: Any = None

    def _get_client(self):
        if self._client is not None:
            return self._client
        try:
            from cortex import CortexAPI
            self._client = CortexAPI(self.url, self.api_key)
        except ImportError:
            self._client = None
        return self._client

    def push_finding(self, finding: dict[str, Any]) -> str:
        client = self._get_client()
        if not client:
            return ""

        try:
            analyzers = client.analyzers.list()
            if not analyzers:
                return ""

            observables = self._build_observables(finding)
            if not observables:
                return ""

            job_ids = []
            for obs in observables:
                result = client.analyzers.run_by_name(
                    analyzer_name="FileInfo_4_0" if obs["type"] == "file" else "Ip_4_0",
                    observable=obs["data"],
                    observable_type=obs["type"],
                )
                job_id = getattr(result, "id", None) or result.get("id", "")
                if job_id:
                    job_ids.append(str(job_id))

            return ",".join(job_ids) if job_ids else ""
        except Exception:
            return ""

    def search(self, query: str) -> list[dict[str, Any]]:
        client = self._get_client()
        if not client:
            return []
        try:
            results = client.analyzers.search(query=query)
            return results if isinstance(results, list) else []
        except Exception:
            return []

    def test_connection(self) -> bool:
        client = self._get_client()
        if not client:
            return False
        try:
            client.analyzers.list()
            return True
        except Exception:
            return False

    @staticmethod
    def _build_observables(finding: dict[str, Any]) -> list[dict[str, str]]:
        observables: list[dict[str, str]] = []
        seen: set[str] = set()

        for event in finding.get("events", []):
            if event.get("src_ip") and event["src_ip"] not in seen:
                observables.append({"data": event["src_ip"], "type": "ip"})
                seen.add(event["src_ip"])
            if event.get("domain") and event["domain"] not in seen:
                observables.append({"data": event["domain"], "type": "domain"})
                seen.add(event["domain"])
            if event.get("hash_value") and event["hash_value"] not in seen:
                observables.append({"data": event["hash_value"], "type": "hash"})
                seen.add(event["hash_value"])

        return observables
