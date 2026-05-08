from __future__ import annotations

import csv
import io
from datetime import datetime
from typing import Iterator
from pathlib import Path

from trace_verify.ingest.base import LogParser
from trace_verify.normalize.schema import NormalizedEvent


CIC_HEADERS = {
    "src_ip": [" Source IP", "Source IP", "Src IP", "srcip"],
    "dst_ip": [" Destination IP", "Destination IP", "Dst IP", "dstip"],
    "src_port": [" Source Port", "Source Port", "Src Port", "sport"],
    "dst_port": [" Destination Port", "Destination Port", "Dst Port", "dport"],
    "protocol": [" Protocol", "Protocol"],
    "timestamp": [" Timestamp", "Timestamp"],
    "label": [" Label", "Label"],
}

CIC_CANONICAL = [
    " Source IP", " Destination IP", " Source Port", " Destination Port",
    " Protocol", " Timestamp", " Label",
]


class CicIdsParser(LogParser):
    name = "cic_ids"

    def can_parse(self, filepath: str) -> bool:
        try:
            with open(filepath) as f:
                header = f.readline().strip()
            has_cic_cols = sum(1 for c in CIC_CANONICAL if c in header)
            return has_cic_cols >= 4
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

        tags = ["cic_ids"]
        raw_str = str(row)

        label = self._get_field(row, "label")
        if label and label.strip().upper() != "BENIGN":
            tags.append(f"cic_label:{label.strip()}")

        kwargs: dict = {"raw": raw_str, "tags": tags, "source": self.name}

        ts = self._get_field(row, "timestamp")
        if ts:
            kwargs["timestamp"] = self._parse_timestamp(ts)

        src_ip = self._get_field(row, "src_ip")
        if src_ip:
            kwargs["src_ip"] = src_ip.strip()

        dst_ip = self._get_field(row, "dst_ip")
        if dst_ip:
            kwargs["dst_ip"] = dst_ip.strip()

        src_port = self._get_field(row, "src_port")
        if src_port:
            try:
                kwargs["src_port"] = int(src_port)
            except (ValueError, TypeError):
                pass

        dst_port = self._get_field(row, "dst_port")
        if dst_port:
            try:
                kwargs["dst_port"] = int(dst_port)
            except (ValueError, TypeError):
                pass

        protocol = self._get_field(row, "protocol")
        if protocol:
            proto_map = {"6": "TCP", "17": "UDP", "1": "ICMP"}
            kwargs["protocol"] = proto_map.get(protocol.strip(), protocol.strip())

        kwargs["event_type"] = self._derive_event_type(label or "", kwargs)

        return NormalizedEvent(parser_confidence=0.9, **kwargs)

    def _derive_event_type(self, label: str, kwargs: dict) -> str:
        if label.upper() == "BENIGN":
            return "normal_traffic"
        attack = label.strip().lower().replace(" ", "_") if label else ""
        if attack:
            return f"attack:{attack}"
        proto = kwargs.get("protocol", "")
        if proto == "TCP":
            return "network_connection"
        if proto == "UDP":
            return "network_flow"
        return "network_event"

    @staticmethod
    def _get_field(row: dict, field: str) -> str | None:
        candidates = CIC_HEADERS.get(field, [])
        for key in row:
            if key in candidates:
                val = row[key]
                if val and val.strip():
                    return val.strip()
        return None

    @staticmethod
    def _parse_timestamp(val: str) -> datetime | None:
        for fmt in [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
            "%d/%m/%Y %H:%M:%S",
            "%m/%d/%Y %H:%M:%S",
        ]:
            try:
                return datetime.strptime(val, fmt)
            except ValueError:
                continue
        try:
            return datetime.fromtimestamp(float(val))
        except (ValueError, TypeError):
            return None
