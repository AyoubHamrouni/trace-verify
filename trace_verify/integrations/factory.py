from __future__ import annotations

from typing import Any, Optional

from trace_verify.integrations.base import SOCConnector

_CONNECTOR_MAP: dict[str, type[SOCConnector]] = {}


def register_connector(name: str, cls: type[SOCConnector]) -> None:
    _CONNECTOR_MAP[name] = cls


def create_connector(name: str, config: dict[str, Any]) -> Optional[SOCConnector]:
    enabled = config.get("enabled", False)
    if not enabled:
        return None

    connector_cls = _CONNECTOR_MAP.get(name.lower())
    if not connector_cls:
        return None

    kwargs: dict[str, Any] = {}

    if name in ("thehive", "misp", "opencti", "cortex"):
        kwargs["url"] = config.get("url", "")
        kwargs["api_key"] = config.get("api_key", "")
        if name == "thehive":
            kwargs["create_case"] = config.get("create_case", True)
            kwargs["severity_map"] = config.get("severity_map", {"high": 3, "medium": 2, "low": 1})
        if name == "misp":
            kwargs["ssl"] = config.get("ssl", True)
            kwargs["sharing_group"] = config.get("sharing_group", 1)
            kwargs["publish"] = config.get("publish", False)

    elif name == "elastic":
        kwargs["hosts"] = config.get("hosts", ["http://localhost:9200"])
        kwargs["api_key"] = config.get("api_key", "")
        kwargs["indices"] = config.get("indices", ["logs-*"])

    elif name == "splunk":
        kwargs["host"] = config.get("host", "localhost")
        kwargs["port"] = config.get("port", 8089)
        kwargs["username"] = config.get("username", "")
        kwargs["password"] = config.get("password", "")

    elif name == "wazuh":
        kwargs["url"] = config.get("url", "")
        kwargs["api_key"] = config.get("api_key", "")

    elif name == "webhook":
        kwargs["url"] = config.get("url", "")
        kwargs["headers"] = config.get("headers", {})

    try:
        return connector_cls(**kwargs)
    except Exception:
        return None


def get_available_connectors() -> dict[str, str]:
    return {name: cls.CONNECTOR_NAME for name, cls in _CONNECTOR_MAP.items()}


def _auto_register():
    from trace_verify.integrations.thehive import TheHiveConnector
    from trace_verify.integrations.cortex import CortexConnector
    from trace_verify.integrations.misp import MISPConnector
    from trace_verify.integrations.elastic import ElasticConnector
    from trace_verify.integrations.splunk import SplunkConnector
    from trace_verify.integrations.wazuh import WazuhConnector
    from trace_verify.integrations.opencti import OpenCTIConnector
    from trace_verify.integrations.webhook import WebhookConnector

    register_connector("thehive", TheHiveConnector)
    register_connector("cortex", CortexConnector)
    register_connector("misp", MISPConnector)
    register_connector("elastic", ElasticConnector)
    register_connector("splunk", SplunkConnector)
    register_connector("wazuh", WazuhConnector)
    register_connector("opencti", OpenCTIConnector)
    register_connector("webhook", WebhookConnector)


_auto_register()
