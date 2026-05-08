from __future__ import annotations

import re
from typing import Iterator
from datetime import datetime

from trace_verify.ingest.base import LogParser
from trace_verify.normalize.schema import NormalizedEvent


class AuditdParser(LogParser):
    name = "auditd"

    _HEADER_RE = re.compile(
        r"^type=(?P<type>\S+)\s+msg=audit\((?P<ts>\d+\.\d+):\d+\):"
    )

    _EXECVE_RE = re.compile(r"a\d+=(?:\"(?P<arg>[^\"]*)\"|\(null\))")
    _SYSCALL_RE = re.compile(
        r"syscall=(?P<syscall>\d+).*?"
        r"uid=(?P<uid>\d+).*?"
        r"auid=(?P<auid>\d+).*?"
        r"exe=\"(?P<exe>[^\"]*)\""
    )
    _PATH_RE = re.compile(r'nametype="(?P<nametype>[^"]+)".*?name="(?P<name>[^"]*)"')
    _HOSTNAME_RE = re.compile(r'hostname=(?:\?|"(?P<host>[^"]*)")')
    _ADDR_RE = re.compile(r'addr=(?:\?|(?P<addr>[0-9.]+))')
    _CRED_ACCT_RE = re.compile(r"acct=\"(?P<acct>[^\"]*)\"")
    _CRED_USER_RE = re.compile(r"grp=\"(?P<grp>[^\"]*)\".*?op=.*?id=(?P<id>\d+)")

    def can_parse(self, filepath: str) -> bool:
        name = filepath.lower()
        if "audit" in name:
            return True
        try:
            with open(filepath) as f:
                sample = "".join(f.readlines()[:10])
            return bool(self._HEADER_RE.search(sample))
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
        m = self._HEADER_RE.match(line)
        if not m:
            return None
        ts = self._extract_timestamp(m.group("ts"))
        audit_type = m.group("type")
        tags = ["auditd", f"audit_type_{audit_type.lower()}"]
        event_type = f"audit_{audit_type.lower()}"

        user = None
        exe = None
        cmd = None
        ip = None
        file_path = None

        if audit_type == "EXECVE":
            args = self._EXECVE_RE.findall(line)
            if args:
                cmd = " ".join(args)
            event_type = "execve"
            tags.append("process_exec")

        if audit_type == "SYSCALL":
            sc = self._SYSCALL_RE.search(line)
            if sc:
                exe = sc.group("exe")
                event_type = "syscall"
                tags.append("syscall")

        if audit_type in ("USER_CMD", "USER_LOGIN", "CRED_ACQ"):
            acct = self._CRED_ACCT_RE.search(line)
            if acct:
                user = acct.group("acct")
            addr = self._ADDR_RE.search(line)
            if addr:
                ip = addr.group("addr") or None
            if audit_type == "USER_LOGIN":
                event_type = "login"
                tags.append("login")
            elif audit_type == "CRED_ACQ":
                event_type = "cred_access"
                tags.append("credential_access")

        if audit_type in ("USER_AUTH", "USER_END"):
            acct = self._CRED_ACCT_RE.search(line)
            if acct:
                user = acct.group("acct")
            event_type = "user_auth" if audit_type == "USER_AUTH" else "user_end"
            tags.append("auth")

        if audit_type == "ADD_USER":
            user_m = re.search(r'name="(?P<name>[^"]*)"', line)
            if user_m:
                user = user_m.group("name")
            event_type = "user_created"
            tags.append("account_creation")

        return NormalizedEvent(
            timestamp=ts, source=self.name, event_type=event_type,
            user=user, process=exe, command=cmd, src_ip=ip,
            file_path=file_path, raw=line, tags=tags, parser_confidence=0.95,
        )

    def _extract_timestamp(self, ts_str: str) -> datetime | None:
        try:
            return datetime.fromtimestamp(float(ts_str))
        except (ValueError, TypeError):
            return None
