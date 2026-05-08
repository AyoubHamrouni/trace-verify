from __future__ import annotations

import re
from typing import Iterator
from datetime import datetime

from trace_verify.ingest.base import LogParser
from trace_verify.normalize.schema import NormalizedEvent


class AuthLogParser(LogParser):
    name = "auth.log"

    _TIMESTAMP_RE = re.compile(
        r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+"
        r"(?P<hour>\d{2}):(?P<min>\d{2}):(?P<sec>\d{2})"
    )

    _SSH_FAILED_RE = re.compile(
        r"Failed password for\s+(?:invalid user\s+)?(?P<user>\S+)\s+"
        r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
    )

    _SSH_ACCEPTED_RE = re.compile(
        r"Accepted password for\s+(?P<user>\S+)\s+"
        r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
    )

    _SUDO_RE = re.compile(
        r"\s+sudo:\s+(?P<user>\S+)\s+:\s+TTY=[^\s]+\s+;"
        r"\s+PWD=(?P<path>[^\s]+)\s+;"
        r"\s+USER=(?P<target_user>\S+)\s+;"
        r"\s+COMMAND=(?P<command>.+)$"
    )

    _USER_ADD_RE = re.compile(r"useradd\s+\[.*?\]\s+new user.*?name=(?P<user>\S+)")

    def can_parse(self, filepath: str) -> bool:
        name = filepath.lower()
        if any(x in name for x in ["auth.log", "secure", "authlog"]):
            return True
        try:
            with open(filepath) as f:
                sample = "".join(f.readlines()[:10])
            return bool(self._SSH_FAILED_RE.search(sample)
                       or self._SSH_ACCEPTED_RE.search(sample)
                       or self._SUDO_RE.search(sample)
                       or self._USER_ADD_RE.search(sample))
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
        ts = self._extract_timestamp(line)
        user, ip, port, command = None, None, None, None
        event_type = "unknown"
        tags = []

        m = self._SSH_FAILED_RE.search(line)
        if m:
            user = m.group("user")
            ip = m.group("ip")
            port = int(m.group("port"))
            event_type = "ssh_failed_login"
            tags = ["auth_failure", "ssh"]

        m2 = self._SSH_ACCEPTED_RE.search(line)
        if m2:
            user = m2.group("user")
            ip = m2.group("ip")
            port = int(m2.group("port"))
            event_type = "ssh_accepted_login"
            tags = ["auth_success", "ssh"]

        m3 = self._SUDO_RE.search(line)
        if m3 and not m and not m2:
            user = m3.group("user")
            command = m3.group("command")
            event_type = "sudo_command"
            tags = ["privilege_escalation", "sudo"]

        m4 = self._USER_ADD_RE.search(line)
        if m4 and not any([m, m2, m3]):
            user = m4.group("user")
            event_type = "user_created"
            tags = ["account_creation", "persistence"]

        if not any([m, m2, m3, m4]):
            if "authentication failure" in line:
                tags = ["auth_failure"]
                event_type = "auth_failure"
                ip = self._extract_ip(line)
                user = self._extract_user_from_failure(line)
            elif "Failed password" in line:
                tags = ["auth_failure", "ssh"]
                event_type = "ssh_failed_login"
                ip = self._extract_ip(line)
                user = self._extract_user_from_failure(line)
            elif "session opened for user" in line:
                tags = ["session"]
                event_type = "session_open"
            elif "session closed" in line:
                tags = ["session"]
                event_type = "session_close"
            else:
                return None

        return NormalizedEvent(
            timestamp=ts,
            source=self.name,
            event_type=event_type,
            src_ip=ip,
            dst_port=port,
            user=user,
            command=command,
            raw=line,
            tags=tags,
            parser_confidence=0.95,
        )

    _MONTH_MAP = {
        "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
    }

    def _extract_timestamp(self, line: str) -> datetime | None:
        m = self._TIMESTAMP_RE.match(line)
        if not m:
            return None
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

    def _extract_ip(self, line: str) -> str | None:
        m = self._IP_RE.search(line)
        return m.group(0) if m else None

    def _extract_user_from_failure(self, line: str) -> str | None:
        m = re.search(r"user\s+(\S+)", line)
        return m.group(1) if m else None
