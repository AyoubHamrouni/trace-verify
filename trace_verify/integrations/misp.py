from __future__ import annotations

from typing import Any, Optional

from trace_verify.integrations.base import SOCConnector


class MISPConnector(SOCConnector):
    CONNECTOR_NAME = "misp"

    def __init__(
        self,
        url: str = "",
        api_key: str = "",
        ssl: bool = True,
        sharing_group: int = 1,
        publish: bool = False,
    ):
        self.url = url
        self.api_key = api_key
        self.ssl = ssl
        self.sharing_group = sharing_group
        self.publish = publish
        self._client: Any = None
        self._pymisp_available = False
        try:
            import pymisp  # noqa: F401
            self._pymisp_available = True
        except ImportError:
            pass

    def _get_client(self):
        if self._client is not None:
            return self._client
        if not self._pymisp_available:
            return None
        try:
            from pymisp import PyMISP
            self._client = PyMISP(self.url, self.api_key, self.ssl)
        except Exception:
            self._client = None
        return self._client

    def push_finding(self, finding: dict[str, Any]) -> str:
        client = self._get_client()
        if not client:
            return ""

        try:
            from pymisp import MISPEvent, MISPAttribute

            event = MISPEvent()
            event.info = f"trace-verify: {finding.get('rule_name', 'unknown')} — {finding.get('summary', '')}"
            event.distribution = self.sharing_group

            for attr_value, attr_type in self._extract_attributes(finding):
                attr = MISPAttribute()
                attr.value = attr_value
                attr.type = attr_type
                event.add_attribute(attr)

            result = client.add_event(event, pythonify=True)
            event_id = getattr(result, "id", "")

            if self.publish and event_id:
                try:
                    client.publish(event_id)
                except Exception:
                    pass

            return str(event_id)
        except Exception:
            return ""

    def search(self, query: str) -> list[dict[str, Any]]:
        client = self._get_client()
        if not client:
            return []
        try:
            results = client.search_index(return_format="json", searchall=query)
            return results if isinstance(results, list) else []
        except Exception:
            return []

    def test_connection(self) -> bool:
        client = self._get_client()
        if not client:
            return False
        try:
            client.get_version()
            return True
        except Exception:
            return False

    def _extract_attributes(self, finding: dict[str, Any]) -> list[tuple[str, str]]:
        attributes: list[tuple[str, str]] = []
        seen: set[str] = set()

        for event in finding.get("events", []):
            if event.get("src_ip") and event["src_ip"] not in seen:
                attributes.append((event["src_ip"], "ip-src"))
                seen.add(event["src_ip"])
            if event.get("dst_ip") and event["dst_ip"] not in seen:
                attributes.append((event["dst_ip"], "ip-dst"))
                seen.add(event["dst_ip"])
            if event.get("domain") and event["domain"] not in seen:
                attributes.append((event["domain"], "domain"))
                seen.add(event["domain"])
            if event.get("hash_value") and event["hash_value"] not in seen:
                h = event["hash_value"]
                atype = "md5" if len(h) == 32 else "sha1" if len(h) == 40 else "sha256"
                attributes.append((h, atype))
                seen.add(h)
            if event.get("url") and event["url"] not in seen:
                attributes.append((event["url"], "url"))
                seen.add(event["url"])

        return attributes
