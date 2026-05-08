from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from trace_verify.integrations.base import SOCConnector
from trace_verify.integrations.factory import (
    _CONNECTOR_MAP,
    create_connector,
    get_available_connectors,
    register_connector,
)
from trace_verify.integrations.thehive import TheHiveConnector
from trace_verify.integrations.misp import MISPConnector
from trace_verify.integrations.elastic import ElasticConnector
from trace_verify.integrations.splunk import SplunkConnector
from trace_verify.integrations.wazuh import WazuhConnector
from trace_verify.integrations.opencti import OpenCTIConnector
from trace_verify.integrations.webhook import WebhookConnector
from trace_verify.integrations.cortex import CortexConnector


SAMPLE_FINDING = {
    "id": "test-inv-123",
    "rule_name": "ssh_brute_force",
    "confidence": "high",
    "mitre_id": "T1110",
    "summary": "SSH brute force detected",
    "ai_summary": None,
    "events": [
        {
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.1",
            "domain": "evil.com",
            "hash_value": "d41d8cd98f00b204e9800998ecf8427e",
        }
    ],
    "raw_evidence": ["Failed password for root from 192.168.1.100"],
    "tags": ["auth_brute_force"],
    "timeline_start": "2024-01-01T00:00:00",
    "timeline_end": "2024-01-01T01:00:00",
}


# ---------------------------------------------------------------------------
# Base class
# ---------------------------------------------------------------------------

class TestSOCConnectorBase:
    def test_cannot_instantiate_abstract(self):
        with pytest.raises(TypeError):
            SOCConnector()

    def test_concrete_subclass(self):
        class TestConnector(SOCConnector):
            CONNECTOR_NAME = "test"

            def push_finding(self, finding): return ""
            def search(self, query): return []
            def test_connection(self): return True

        c = TestConnector()
        assert c.name() == "test"
        assert c.push_finding({}) == ""
        assert c.search("q") == []
        assert c.test_connection() is True


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

class TestConnectorFactory:
    def test_auto_register_all_connectors(self):
        assert "thehive" in _CONNECTOR_MAP
        assert "cortex" in _CONNECTOR_MAP
        assert "misp" in _CONNECTOR_MAP
        assert "elastic" in _CONNECTOR_MAP
        assert "splunk" in _CONNECTOR_MAP
        assert "wazuh" in _CONNECTOR_MAP
        assert "opencti" in _CONNECTOR_MAP
        assert "webhook" in _CONNECTOR_MAP

    def test_get_available_connectors(self):
        available = get_available_connectors()
        assert "thehive" in available
        assert available["thehive"] == "thehive"
        assert available["elastic"] == "elastic"

    def test_create_connector_disabled(self):
        conn = create_connector("thehive", {"enabled": False})
        assert conn is None

    def test_create_connector_unknown(self):
        conn = create_connector("nonexistent", {"enabled": True})
        assert conn is None

    def test_create_connector_thehive_enabled(self):
        with patch.dict(_CONNECTOR_MAP, {
            "thehive": TheHiveConnector,
        }):
            conn = create_connector("thehive", {
                "enabled": True,
                "url": "http://thehive:9000",
                "api_key": "test-key",
                "create_case": True,
                "severity_map": {"high": 3, "medium": 2, "low": 1},
            })
            assert conn is not None
            assert conn.name() == "thehive"

    def test_create_connector_elastic_enabled(self):
        with patch.dict(_CONNECTOR_MAP, {"elastic": ElasticConnector}):
            conn = create_connector("elastic", {
                "enabled": True,
                "hosts": ["http://localhost:9200"],
                "api_key": "test-key",
                "indices": ["logs-*"],
            })
            assert conn is not None
            assert conn.name() == "elastic"

    def test_create_connector_webhook_no_deps(self):
        conn = create_connector("webhook", {
            "enabled": True,
            "url": "http://localhost:9999/hook",
            "headers": {"X-Custom": "value"},
        })
        assert conn is not None
        assert conn.name() == "webhook"

    def test_create_connector_returns_none_on_error(self):
        class BrokenConnector(SOCConnector):
            CONNECTOR_NAME = "broken"
            def __init__(self, **kwargs):
                raise RuntimeError("fail")
            def push_finding(self, finding): return ""
            def search(self, query): return []
            def test_connection(self): return True

        register_connector("broken", BrokenConnector)
        conn = create_connector("broken", {"enabled": True})
        assert conn is None

    def test_register_overwrites(self):
        class FakeConnector(SOCConnector):
            CONNECTOR_NAME = "fake"
            def push_finding(self, finding): return ""
            def search(self, query): return []
            def test_connection(self): return True

        register_connector("test_overwrite", FakeConnector)
        assert "test_overwrite" in _CONNECTOR_MAP
        assert _CONNECTOR_MAP["test_overwrite"] == FakeConnector


# ---------------------------------------------------------------------------
# TheHive
# ---------------------------------------------------------------------------

class TestTheHiveConnector:
    def test_connector_name(self):
        c = TheHiveConnector("http://hive:9000", "key")
        assert c.name() == "thehive"

    def test_push_finding_no_sdk(self):
        c = TheHiveConnector("http://hive:9000", "key")
        result = c.push_finding(SAMPLE_FINDING)
        assert result == ""

    def test_search_no_sdk(self):
        c = TheHiveConnector("http://hive:9000", "key")
        result = c.search("test")
        assert result == []

    def test_test_connection_no_sdk(self):
        c = TheHiveConnector("http://hive:9000", "key")
        assert c.test_connection() is False

    def test_push_finding_sdk_available(self):
        c = TheHiveConnector("http://hive:9000", "key")
        mock_client = MagicMock()
        mock_client.alert.create.return_value = {"id": "alert-123"}
        mock_client.alert.promote_to_case.return_value = None
        with patch.object(c, "_get_client", return_value=mock_client):
            result = c.push_finding(SAMPLE_FINDING)
            assert result == "alert-123"
            mock_client.alert.create.assert_called_once()
            mock_client.alert.promote_to_case.assert_called_once_with("alert-123")

    def test_build_observables(self):
        observables = TheHiveConnector._build_observables(SAMPLE_FINDING)
        assert len(observables) >= 1
        assert any(o["dataType"] == "ip" and o["data"] == "192.168.1.100" for o in observables)
        assert any(o["dataType"] == "domain" and o["data"] == "evil.com" for o in observables)
        assert any(o["dataType"] == "hash" for o in observables)


# ---------------------------------------------------------------------------
# MISP
# ---------------------------------------------------------------------------

class TestMISPConnector:
    def test_connector_name(self):
        c = MISPConnector("http://misp", "key")
        assert c.name() == "misp"

    def test_push_finding_no_sdk(self):
        c = MISPConnector("http://misp", "key")
        assert c.push_finding(SAMPLE_FINDING) == ""

    def test_search_no_sdk(self):
        c = MISPConnector("http://misp", "key")
        assert c.search("test") == []

    def test_test_connection_no_sdk(self):
        c = MISPConnector("http://misp", "key")
        assert c.test_connection() is False

    def test_extract_attributes(self):
        c = MISPConnector("http://misp", "key")
        attrs = c._extract_attributes(SAMPLE_FINDING)
        attr_map = dict(attrs)
        assert "192.168.1.100" in attr_map
        assert attr_map["192.168.1.100"] == "ip-src"
        assert "10.0.0.1" in attr_map
        assert attr_map["10.0.0.1"] == "ip-dst"
        assert "evil.com" in attr_map
        assert attr_map["evil.com"] == "domain"
        assert "d41d8cd98f00b204e9800998ecf8427e" in attr_map
        assert attr_map["d41d8cd98f00b204e9800998ecf8427e"] == "md5"

    def test_push_finding_sdk_available(self):
        import sys

        c = MISPConnector("http://misp", "key", publish=True)

        mock_pymisp = MagicMock()
        mock_misp_event_cls = MagicMock()
        mock_misp_event_instance = MagicMock()
        mock_misp_event_instance.id = "42"
        mock_misp_event_cls.return_value = mock_misp_event_instance
        mock_pymisp.MISPEvent = mock_misp_event_cls
        mock_pymisp.MISPAttribute = MagicMock()
        mock_pymisp.PyMISP = MagicMock()

        mock_client = MagicMock()
        mock_client.add_event.return_value = mock_misp_event_instance

        with patch.dict("sys.modules", {"pymisp": mock_pymisp}):
            c._pymisp_available = True
            with patch.object(c, "_get_client", return_value=mock_client):
                result = c.push_finding(SAMPLE_FINDING)
                assert result == "42"
                mock_client.add_event.assert_called_once()
                mock_client.publish.assert_called_once_with("42")


# ---------------------------------------------------------------------------
# Elastic
# ---------------------------------------------------------------------------

class TestElasticConnector:
    def test_connector_name(self):
        c = ElasticConnector()
        assert c.name() == "elastic"

    def test_push_finding_no_sdk(self):
        c = ElasticConnector()
        assert c.push_finding(SAMPLE_FINDING) == ""

    def test_search_no_sdk(self):
        c = ElasticConnector()
        assert c.search("test") == []

    def test_test_connection_no_sdk(self):
        c = ElasticConnector()
        assert c.test_connection() is False

    def test_push_finding_sdk_available(self):
        c = ElasticConnector(hosts=["http://es:9200"], indices=["test-*"])
        mock_client = MagicMock()
        mock_client.index.return_value = {"_id": "doc-1"}
        with patch.object(c, "_get_client", return_value=mock_client):
            result = c.push_finding(SAMPLE_FINDING)
            assert result == "doc-1"
            mock_client.index.assert_called_once()

    def test_default_indices(self):
        c = ElasticConnector()
        assert c.indices == ["logs-*"]

    def test_search_sdk_available(self):
        c = ElasticConnector()
        mock_client = MagicMock()
        mock_client.search.return_value = {
            "hits": {"hits": [{"_source": {"rule_name": "test"}}]}
        }
        with patch.object(c, "_get_client", return_value=mock_client):
            results = c.search("rule_name:test")
            assert len(results) == 1
            assert results[0]["rule_name"] == "test"


# ---------------------------------------------------------------------------
# Splunk
# ---------------------------------------------------------------------------

class TestSplunkConnector:
    def test_connector_name(self):
        c = SplunkConnector()
        assert c.name() == "splunk"

    def test_push_finding_no_sdk(self):
        c = SplunkConnector()
        assert c.push_finding(SAMPLE_FINDING) == ""

    def test_search_no_sdk(self):
        c = SplunkConnector()
        assert c.search("test") == []

    def test_test_connection_no_sdk(self):
        c = SplunkConnector()
        assert c.test_connection() is False

    def test_default_values(self):
        c = SplunkConnector()
        assert c.host == "localhost"
        assert c.port == 8089


# ---------------------------------------------------------------------------
# Wazuh
# ---------------------------------------------------------------------------

class TestWazuhConnector:
    def test_connector_name(self):
        c = WazuhConnector("http://wazuh", "key")
        assert c.name() == "wazuh"

    def test_push_finding_no_sdk(self):
        c = WazuhConnector("http://wazuh", "key")
        assert c.push_finding(SAMPLE_FINDING) == ""

    def test_search_no_sdk(self):
        c = WazuhConnector("http://wazuh", "key")
        assert c.search("test") == []

    def test_test_connection_no_sdk(self):
        c = WazuhConnector("http://wazuh", "key")
        assert c.test_connection() is False

    def test_confidence_to_level(self):
        assert WazuhConnector._confidence_to_level("high") == 12
        assert WazuhConnector._confidence_to_level("medium") == 8
        assert WazuhConnector._confidence_to_level("low") == 5
        assert WazuhConnector._confidence_to_level("unknown") == 5


# ---------------------------------------------------------------------------
# OpenCTI
# ---------------------------------------------------------------------------

class TestOpenCTIConnector:
    def test_connector_name(self):
        c = OpenCTIConnector("http://opencti", "key")
        assert c.name() == "opencti"

    def test_push_finding_no_sdk(self):
        c = OpenCTIConnector("http://opencti", "key")
        assert c.push_finding(SAMPLE_FINDING) == ""

    def test_search_no_sdk(self):
        c = OpenCTIConnector("http://opencti", "key")
        assert c.search("test") == []

    def test_test_connection_no_sdk(self):
        c = OpenCTIConnector("http://opencti", "key")
        assert c.test_connection() is False


# ---------------------------------------------------------------------------
# Cortex
# ---------------------------------------------------------------------------

class TestCortexConnector:
    def test_connector_name(self):
        c = CortexConnector("http://cortex:9001", "key")
        assert c.name() == "cortex"

    def test_push_finding_no_sdk(self):
        c = CortexConnector("http://cortex:9001", "key")
        assert c.push_finding(SAMPLE_FINDING) == ""

    def test_search_no_sdk(self):
        c = CortexConnector("http://cortex:9001", "key")
        assert c.search("test") == []

    def test_test_connection_no_sdk(self):
        c = CortexConnector("http://cortex:9001", "key")
        assert c.test_connection() is False

    def test_build_observables(self):
        obs = CortexConnector._build_observables(SAMPLE_FINDING)
        assert len(obs) >= 1
        assert any(o["data"] == "192.168.1.100" and o["type"] == "ip" for o in obs)
        assert any(o["data"] == "evil.com" and o["type"] == "domain" for o in obs)


# ---------------------------------------------------------------------------
# Webhook (no external SDK needed)
# ---------------------------------------------------------------------------

class TestWebhookConnector:
    def test_connector_name(self):
        c = WebhookConnector()
        assert c.name() == "webhook"

    def test_push_finding_no_url(self):
        c = WebhookConnector()
        assert c.push_finding(SAMPLE_FINDING) == ""

    def test_search_returns_empty(self):
        c = WebhookConnector()
        assert c.search("test") == []

    def test_test_connection_no_url(self):
        c = WebhookConnector()
        assert c.test_connection() is False

    @patch("trace_verify.integrations.webhook.urlopen")
    def test_push_finding_success(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.read.return_value = b"ok-123"
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        c = WebhookConnector(url="http://soar/webhook", headers={"X-Custom": "val"})
        result = c.push_finding(SAMPLE_FINDING)
        assert result == "ok-123"

        call_args = mock_urlopen.call_args
        assert call_args is not None
        req = call_args[0][0]
        assert req.method == "POST"
        assert req.full_url == "http://soar/webhook"
        assert req.get_header("Content-type") == "application/json"
        assert req.get_header("X-custom") == "val"

        body = json.loads(req.data)
        assert body["rule_name"] == "ssh_brute_force"
        assert body["confidence"] == "high"
        assert body["mitre_id"] == "T1110"
        assert body["source"] == "trace-verify"
        assert body["event_count"] == 1

    @patch("trace_verify.integrations.webhook.urlopen")
    def test_push_finding_http_error(self, mock_urlopen):
        from urllib.error import URLError
        mock_urlopen.side_effect = URLError("connection refused")

        c = WebhookConnector(url="http://soar/webhook")
        result = c.push_finding(SAMPLE_FINDING)
        assert result == ""

    @patch("trace_verify.integrations.webhook.urlopen")
    def test_test_connection_success(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        c = WebhookConnector(url="http://soar/webhook")
        assert c.test_connection() is True

    @patch("trace_verify.integrations.webhook.urlopen")
    def test_test_connection_failure(self, mock_urlopen):
        from urllib.error import URLError
        mock_urlopen.side_effect = URLError("fail")

        c = WebhookConnector(url="http://soar/webhook")
        assert c.test_connection() is False

    def test_default_content_type_header(self):
        c = WebhookConnector(url="http://test")
        assert c.headers["Content-Type"] == "application/json"

    def test_custom_headers_preserved(self):
        c = WebhookConnector(url="http://test", headers={"Authorization": "Bearer tok"})
        assert c.headers["Authorization"] == "Bearer tok"
        assert c.headers["Content-Type"] == "application/json"
