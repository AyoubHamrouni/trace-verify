from __future__ import annotations

import json
from typing import Iterator
from datetime import datetime
from pathlib import Path

from trace_verify.ingest.base import LogParser
from trace_verify.normalize.schema import NormalizedEvent


class SuricataParser(LogParser):
    name = "suricata"

    def can_parse(self, filepath: str) -> bool:
        name = Path(filepath).name.lower()
        if name in ("eve.json", "eve.log"):
            return True
        try:
            with open(filepath) as f:
                sample = f.readline().strip()
            data = json.loads(sample)
            return "event_type" in data
        except Exception:
            return False

    def parse(self, filepath: str) -> Iterator[NormalizedEvent]:
        with open(filepath) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                event = self._parse_event(data)
                if event:
                    yield event

    def _parse_event(self, data: dict) -> NormalizedEvent | None:
        event_type = data.get("event_type", "unknown")
        ts_str = data.get("timestamp", "")
        ts = self._parse_timestamp(ts_str)
        src_ip = None
        dst_ip = None
        src_port = None
        dst_port = None
        protocol = None
        raw = json.dumps(data, ensure_ascii=False)
        tags = ["suricata", f"event_{event_type}"]

        if "src_ip" in data:
            src_ip = data.get("src_ip")
        if "dest_ip" in data:
            dst_ip = data.get("dest_ip")

        if event_type == "flow":
            flow = data.get("flow", data)
            src_ip = src_ip or flow.get("src_ip")
            dst_ip = dst_ip or flow.get("dest_ip")
            protocol = data.get("proto")
            src_port = data.get("src_port")
            dst_port = data.get("dest_port")
            event_type = "network_flow"
            tags.append("network")

        elif event_type == "alert":
            alert = data.get("alert", {})
            severity = alert.get("severity", 3)
            sig = alert.get("signature", "")
            category = alert.get("category", "")
            src_ip = data.get("src_ip")
            dst_ip = data.get("dest_ip")
            src_port = data.get("src_port")
            dst_port = data.get("dest_port")
            protocol = data.get("proto")
            event_type = f"alert_{category.lower().replace(' ', '_')}" if category else "alert"
            tags.append(f"sev_{severity}")
            if "signature" in alert:
                tags.append(alert["signature"].replace(" ", "_").lower()[:50])

        elif event_type == "dns":
            dns = data.get("dns", {})
            query = dns.get("rrname", "")
            rrtype = dns.get("rrtype", "")
            answers = dns.get("rdata", [])
            src_ip = data.get("src_ip")
            dst_ip = data.get("dest_ip")
            event_type = "dns_query"
            tags.append("dns")
            return NormalizedEvent(
                timestamp=ts, source=self.name, event_type=event_type,
                src_ip=src_ip, dst_ip=dst_ip, domain=query,
                raw=raw, tags=tags + [f"dns_query_{query[:50]}"],
                parser_confidence=0.95,
            )

        elif event_type == "http":
            http = data.get("http", {})
            hostname = http.get("hostname", "")
            url = http.get("url", "")
            method = http.get("http_method", "")
            src_ip = data.get("src_ip")
            dst_ip = data.get("dest_ip")
            src_port = data.get("src_port")
            dst_port = data.get("dest_port")
            event_type = "http_request"
            tags.append("http")
            return NormalizedEvent(
                timestamp=ts, source=self.name, event_type=event_type,
                src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port,
                domain=hostname, raw=raw, tags=tags + [f"http_{method.lower()}"],
                parser_confidence=0.95,
            )

        elif event_type == "tls":
            tls = data.get("tls", {})
            sni = tls.get("sni", "")
            src_ip = data.get("src_ip")
            dst_ip = data.get("dest_ip")
            event_type = "tls_handshake"
            tags.append("tls")
            return NormalizedEvent(
                timestamp=ts, source=self.name, event_type=event_type,
                src_ip=src_ip, dst_ip=dst_ip, domain=sni,
                raw=raw, tags=tags, parser_confidence=0.95,
            )

        elif event_type == "ssh":
            ssh = data.get("ssh", {})
            src_ip = data.get("src_ip")
            dst_ip = data.get("dest_ip")
            client_ver = ssh.get("client", {}).get("software_version", "")
            event_type = "ssh_connection"
            tags.append("ssh")
            return NormalizedEvent(
                timestamp=ts, source=self.name, event_type=event_type,
                src_ip=src_ip, dst_ip=dst_ip, raw=raw,
                tags=tags, parser_confidence=0.95,
            )

        elif event_type == "flow":
            return NormalizedEvent(
                timestamp=ts, source=self.name, event_type="flow",
                src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol=protocol, raw=raw, tags=tags,
                parser_confidence=0.9,
            )

        else:
            return None

        return NormalizedEvent(
            timestamp=ts, source=self.name, event_type=event_type,
            src_ip=src_ip, dst_ip=dst_ip,
            src_port=src_port, dst_port=dst_port,
            protocol=protocol, raw=raw, tags=tags,
            parser_confidence=0.9,
        )

    def _parse_timestamp(self, ts_str: str) -> datetime | None:
        if not ts_str:
            return None
        try:
            return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            try:
                return datetime.strptime(ts_str[:19], "%Y-%m-%dT%H:%M:%S")
            except (ValueError, TypeError):
                return None
