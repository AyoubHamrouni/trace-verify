from __future__ import annotations

import json
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

from trace_verify.integrations.base import SOCConnector


class WebhookConnector(SOCConnector):
    CONNECTOR_NAME = "webhook"

    def __init__(self, url: str = "", headers: dict[str, str] | None = None):
        self.url = url
        self.headers = headers or {}
        if "Content-Type" not in self.headers:
            self.headers["Content-Type"] = "application/json"

    def push_finding(self, finding: dict[str, Any]) -> str:
        if not self.url:
            return ""

        payload = {
            "source": "trace-verify",
            "type": "finding",
            "rule_name": finding.get("rule_name", ""),
            "confidence": finding.get("confidence", ""),
            "mitre_id": finding.get("mitre_id"),
            "summary": finding.get("summary", ""),
            "ai_summary": finding.get("ai_summary"),
            "tags": finding.get("tags", []),
            "raw_evidence": finding.get("raw_evidence", [])[:20],
            "event_count": len(finding.get("events", [])),
            "timeline_start": finding.get("timeline_start"),
            "timeline_end": finding.get("timeline_end"),
            "trigger_id": finding.get("id", ""),
        }

        try:
            data = json.dumps(payload).encode("utf-8")
            req = Request(self.url, data=data, headers=self.headers, method="POST")
            with urlopen(req, timeout=30) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return body[:200]
        except (URLError, OSError, ValueError):
            return ""

    def search(self, query: str) -> list[dict[str, Any]]:
        return []

    def test_connection(self) -> bool:
        if not self.url:
            return False
        try:
            req = Request(self.url, method="HEAD")
            with urlopen(req, timeout=10) as resp:
                return resp.status < 500
        except (URLError, OSError):
            return False
