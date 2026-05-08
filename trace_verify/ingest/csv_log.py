from __future__ import annotations

import csv
import io
from typing import Iterator
from datetime import datetime
from pathlib import Path

from trace_verify.ingest.base import LogParser
from trace_verify.normalize.schema import NormalizedEvent


class CsvLogParser(LogParser):
    name = "csv"

    def __init__(self, column_map: dict[str, str] | None = None):
        self.column_map = column_map or {
            "timestamp": ["timestamp", "ts", "time", "date", "datetime"],
            "event_type": ["event_type", "event", "type", "category", "log_type"],
            "src_ip": ["src_ip", "srcip", "source_ip", "source", "sip", "client_ip"],
            "dst_ip": ["dst_ip", "dstip", "dest_ip", "destination", "dip", "server_ip"],
            "src_port": ["src_port", "srcport", "sport"],
            "dst_port": ["dst_port", "dstport", "dport"],
            "protocol": ["protocol", "proto"],
            "user": ["user", "username", "account", "uid"],
            "process": ["process", "process_name", "exe"],
            "command": ["command", "cmd", "args"],
            "file_path": ["file_path", "filepath", "path", "file", "filename"],
            "domain": ["domain", "hostname", "host", "query", "fqdn"],
            "hash_value": ["hash", "md5", "sha1", "sha256"],
        }
        self._header_row: list[str] | None = None

    def can_parse(self, filepath: str) -> bool:
        try:
            with open(filepath) as f:
                header = f.readline().strip()
                f.readline()
            has_comma_or_tab = "," in header or "\t" in header
            has_candidates = any(
                any(col in header.lower() for col in candidates)
                for candidates in self.column_map.values()
            )
            return has_comma_or_tab and has_candidates
        except Exception:
            return False

    def parse(self, filepath: str) -> Iterator[NormalizedEvent]:
        with open(filepath) as f:
            sample = f.read(8192)
            f.seek(0)
            dialect = csv.Sniffer().sniff(sample)
            reader = csv.DictReader(f, dialect=dialect)
            for row in reader:
                event = self._parse_row(dict(row))
                if event:
                    yield event

    def _parse_row(self, row: dict) -> NormalizedEvent | None:
        if not row:
            return None
        kwargs: dict = {"raw": str(row), "tags": ["csv"], "source": self.name}

        for field, candidates in self.column_map.items():
            for candidate in candidates:
                for key in row:
                    if key.strip().lower() == candidate:
                        val = row[key]
                        if val and val.strip():
                            if field == "timestamp":
                                kwargs[field] = self._parse_timestamp(val)
                            elif field in ("src_port", "dst_port"):
                                try:
                                    kwargs[field] = int(val)
                                except (ValueError, TypeError):
                                    pass
                            else:
                                kwargs[field] = val.strip()
                        break
                if field in kwargs:
                    break

        if not kwargs.get("event_type"):
            kwargs["event_type"] = "csv_event"
        if not kwargs.get("timestamp"):
            kwargs["timestamp"] = None

        return NormalizedEvent(parser_confidence=0.8, **kwargs)

    def _parse_timestamp(self, val: str) -> datetime | None:
        for fmt in [
            "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S",
            "%m/%d/%Y %H:%M:%S", "%d-%b-%Y %H:%M:%S",
        ]:
            try:
                return datetime.strptime(val, fmt)
            except ValueError:
                continue
        try:
            return datetime.fromtimestamp(float(val))
        except (ValueError, TypeError):
            return None
