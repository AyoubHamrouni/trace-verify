from __future__ import annotations

import re
from typing import Iterator
from datetime import datetime

from trace_verify.ingest.base import LogParser
from trace_verify.normalize.schema import NormalizedEvent


class SyslogParser(LogParser):
    name = "syslog"

    _RFC3164_RE = re.compile(
        r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+"
        r"(?P<hour>\d{2}):(?P<min>\d{2}):(?P<sec>\d{2})\s+"
        r"(?P<host>\S+)\s+(?P<app>[^\[:]+)"
    )

    _CRON_RE = re.compile(r"\((?P<user>\S+)\)\s+CMD\s+\((?P<command>.+)\)")
    _SERVICE_RE = re.compile(r"(?:started|stopped|failed)\s+(?P<service>\S+)")

    _MONTH_MAP = {
        "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
    }

    def can_parse(self, filepath: str) -> bool:
        name = filepath.lower()
        if any(x in name for x in ["syslog", "messages", "kern.log", "daemon.log"]):
            return True
        try:
            with open(filepath) as f:
                sample = "".join(f.readlines()[:10])
            return bool(self._RFC3164_RE.search(sample))
        except Exception:
            return False

    def parse(self, filepath: str) -> Iterator[NormalizedEvent]:
        with open(filepath) as f:
            for line in f:
                line = line.rstrip("\n")
                if not line:
                    continue
                event = self._parse_line(line)
                if event:
                    yield event

    def _parse_line(self, line: str) -> NormalizedEvent | None:
        m = self._RFC3164_RE.match(line)
        if not m:
            return None
        ts = self._extract_timestamp(m)
        app = m.group("app").rstrip(":")
        tags = ["syslog"]
        event_type = "syslog_entry"

        cron = self._CRON_RE.search(line)
        if cron:
            event_type = "cron_job"
            tags.append("cron")
            return NormalizedEvent(
                timestamp=ts, source=self.name, event_type=event_type,
                user=cron.group("user"), command=cron.group("command"),
                process="cron", raw=line, tags=tags, parser_confidence=0.95,
            )

        svc = self._SERVICE_RE.search(line)
        if svc:
            event_type = f"service_{svc.group('service').lower()}"
            tags.append("service")

        user = self._extract_user(line)
        ip = self._extract_ip(line)

        if "failed" in line.lower() and "password" in line.lower():
            event_type = "auth_failure"
            tags.append("auth_failure")

        return NormalizedEvent(
            timestamp=ts, source=self.name, event_type=event_type,
            process=app, user=user, src_ip=ip, raw=line, tags=tags,
            parser_confidence=0.9,
        )

    def _extract_timestamp(self, m: re.Match) -> datetime | None:
        now = datetime.now()
        return datetime(
            year=now.year,
            month=self._MONTH_MAP.get(m.group("month"), 1),
            day=int(m.group("day")),
            hour=int(m.group("hour")),
            minute=int(m.group("min")),
            second=int(m.group("sec")),
        )

    _IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    _USER_RE = re.compile(r"\buser\s+(\S+)", re.IGNORECASE)

    def _extract_ip(self, line: str) -> str | None:
        m = self._IP_RE.search(line)
        return m.group(0) if m else None

    def _extract_user(self, line: str) -> str | None:
        m = self._USER_RE.search(line)
        return m.group(1) if m else None
