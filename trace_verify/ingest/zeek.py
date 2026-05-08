from __future__ import annotations

from typing import Iterator
from datetime import datetime
from pathlib import Path

from trace_verify.ingest.base import LogParser
from trace_verify.normalize.schema import NormalizedEvent


class ZeekParser(LogParser):
    name = "zeek"

    SEPARATOR = "\t"

    def can_parse(self, filepath: str) -> bool:
        name = Path(filepath).name.lower()
        if name.endswith(".log") and ("conn" in name or "dns" in name or "http" in name or "ssl" in name or "ssh" in name or "files" in name or "notice" in name or "weird" in name or "x509" in name):
            try:
                with open(filepath) as f:
                    header = f.readline().strip()
                return header.startswith("#separator") or header.startswith("#fields")
            except Exception:
                return False
        return False

    _TYPE_MAP = {
        "conn": "network_connection",
        "dns": "dns_query",
        "http": "http_request",
        "ssl": "tls_handshake",
        "ssh": "ssh_connection",
        "files": "file_transfer",
        "notice": "notice",
        "weird": "weird",
    }

    def parse(self, filepath: str) -> Iterator[NormalizedEvent]:
        log_type = self._detect_log_type(filepath)
        fields = []
        with open(filepath) as f:
            for line in f:
                line = line.rstrip("\n")
                if not line:
                    continue
                if line.startswith("#separator"):
                    self.SEPARATOR = self._parse_separator(line)
                    continue
                if line.startswith("#fields"):
                    fields = line[8:].split(self.SEPARATOR)
                    continue
                if line.startswith("#"):
                    continue
                if not fields:
                    continue
                event = self._parse_line(line, fields, log_type)
                if event:
                    yield event

    def _detect_log_type(self, filepath: str) -> str:
        name = Path(filepath).name.lower()
        for key, val in self._TYPE_MAP.items():
            if key in name:
                return val
        return "unknown"

    def _parse_separator(self, line: str) -> str:
        parts = line.split()
        if len(parts) >= 2:
            raw = parts[1].strip()
            return raw.encode().decode("unicode_escape")
        return "\t"

    def _parse_line(self, line: str, fields: list[str], log_type: str) -> NormalizedEvent | None:
        values = line.split(self.SEPARATOR)
        if len(values) != len(fields):
            return None
        data = dict(zip(fields, values))
        ts = self._parse_timestamp(data.get("ts", ""))
        tags = ["zeek", log_type]
        event_type = log_type
        src_ip = data.get("id.orig_h") or data.get("orig_h")
        dst_ip = data.get("id.resp_h") or data.get("resp_h")
        src_port = self._to_int(data.get("id.orig_p") or data.get("orig_p"))
        dst_port = self._to_int(data.get("id.resp_p") or data.get("resp_p"))
        protocol = data.get("proto")
        user = data.get("user", data.get("username"))
        domain = None
        command = None

        if log_type == "dns_query":
            domain = data.get("query")
            event_type = "dns_query"
        elif log_type == "http_request":
            domain = data.get("host")
            command = f"{data.get('method', '')} {data.get('uri', '')}"
            event_type = "http_request"
        elif log_type == "tls_handshake":
            domain = data.get("server_name")
            event_type = "tls_handshake"
        elif log_type == "ssh_connection":
            user = data.get("auth_success") or data.get("client")
            event_type = "ssh_connection"
        elif log_type == "network_connection":
            event_type = "network_connection"
        elif log_type == "notice":
            event_type = f"notice_{data.get('notice_type', 'unknown')}"
            tags.append(data.get("msg", "").replace(" ", "_")[:50])

        return NormalizedEvent(
            timestamp=ts, source=self.name, event_type=event_type,
            src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port,
            protocol=protocol, user=user, domain=domain, command=command,
            raw=line, tags=tags, parser_confidence=0.95,
        )

    def _parse_timestamp(self, ts_str: str) -> datetime | None:
        if not ts_str:
            return None
        try:
            return datetime.fromtimestamp(float(ts_str))
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _to_int(val: str | None) -> int | None:
        if val is None:
            return None
        try:
            return int(val)
        except (ValueError, TypeError):
            return None
