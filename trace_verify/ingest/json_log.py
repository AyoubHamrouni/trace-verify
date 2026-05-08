from __future__ import annotations

import json
from typing import Iterator
from datetime import datetime
from pathlib import Path

from trace_verify.ingest.base import LogParser
from trace_verify.normalize.schema import NormalizedEvent


class JsonLogParser(LogParser):
    name = "json"

    _FIELD_MAP = {
        "timestamp": ["timestamp", "ts", "time", "date", "@timestamp", "datetime"],
        "event_type": ["event_type", "event", "type", "log_type", "logtype", "category"],
        "src_ip": ["src_ip", "source_ip", "srcip", "src", "source", "sip", "client_ip"],
        "dst_ip": ["dst_ip", "dest_ip", "dstip", "dest", "destination", "dip", "server_ip"],
        "src_port": ["src_port", "source_port", "srcport", "sport"],
        "dst_port": ["dst_port", "dest_port", "dstport", "dport"],
        "protocol": ["protocol", "proto", "transport"],
        "user": ["user", "username", "user_name", "account", "userid", "uid"],
        "process": ["process", "process_name", "proc", "exe", "executable"],
        "command": ["command", "cmd", "args", "argv", "exec"],
        "file_path": ["file_path", "filepath", "path", "file", "filename", "target_path"],
        "domain": ["domain", "hostname", "host", "query", "fqdn", "sni"],
        "hash_value": ["hash", "hash_value", "md5", "sha1", "sha256", "sha"],
        "tags": ["tags", "labels", "tag"],
    }

    def can_parse(self, filepath: str) -> bool:
        name = filepath.lower()
        if "windows" in name and ".evtx" in name:
            return False
        try:
            with open(filepath) as f:
                sample = f.readline().strip()
            data = json.loads(sample)
            return isinstance(data, dict)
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
        if not isinstance(data, dict):
            return None
        raw = json.dumps(data, ensure_ascii=False)
        kwargs: dict = {"raw": raw, "tags": [], "source": self.name}

        for field, candidates in self._FIELD_MAP.items():
            for key in candidates:
                if key in data and data[key] is not None:
                    val = data[key]
                    if field == "tags":
                        if isinstance(val, str):
                            kwargs.setdefault(field, []).append(val)
                        elif isinstance(val, list):
                            kwargs.setdefault(field, []).extend(str(v) for v in val)
                    elif field == "timestamp":
                        kwargs[field] = self._parse_timestamp(val)
                    elif field in ("src_port", "dst_port"):
                        try:
                            kwargs[field] = int(val)
                        except (ValueError, TypeError):
                            pass
                    else:
                        kwargs[field] = str(val) if not isinstance(val, str) else val
                    break

        if not kwargs.get("event_type"):
            kwargs["event_type"] = data.get("event_type", "json_event")
        if "tags" not in kwargs:
            kwargs["tags"] = ["json"]

        return NormalizedEvent(parser_confidence=0.85, **kwargs)

    def _parse_timestamp(self, val: object) -> datetime | None:
        if isinstance(val, (int, float)):
            try:
                return datetime.fromtimestamp(float(val))
            except (ValueError, TypeError):
                return None
        if isinstance(val, str):
            for fmt in [
                "%Y-%m-%dT%H:%M:%S.%fZ",
                "%Y-%m-%dT%H:%M:%S.%f",
                "%Y-%m-%dT%H:%M:%SZ",
                "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%d %H:%M:%S",
                "%Y/%m/%d %H:%M:%S",
            ]:
                try:
                    return datetime.strptime(val, fmt)
                except ValueError:
                    continue
        return None
