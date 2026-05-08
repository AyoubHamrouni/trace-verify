from __future__ import annotations

from typing import Iterator
from datetime import datetime

from trace_verify.ingest.base import LogParser
from trace_verify.normalize.schema import NormalizedEvent

try:
    import Evtx.Evtx as evtx
    import Evtx.Views as evtx_views
    HAS_EVTX = True
except ImportError:
    HAS_EVTX = False

_EVENT_ID_MAP = {
    4624: "logon_success",
    4625: "logon_failure",
    4634: "logoff",
    4648: "logon_explicit",
    4672: "admin_logon",
    4688: "process_created",
    4689: "process_exited",
    4698: "scheduled_task_created",
    4699: "scheduled_task_deleted",
    4700: "scheduled_task_enabled",
    4701: "scheduled_task_disabled",
    4702: "scheduled_task_updated",
    4719: "audit_policy_changed",
    4720: "user_created",
    4722: "user_enabled",
    4724: "password_reset",
    4728: "group_member_added",
    4732: "group_member_added_local",
    4740: "account_locked",
    4768: "kerberos_tgt_requested",
    4769: "kerberos_service_ticket_requested",
    4771: "kerberos_pre_auth_failed",
    4776: "credential_validation",
    4781: "user_name_changed",
    4793: "password_policy_check",
    4798: "user_local_group_membership_enum",
    4799: "security_local_group_membership_enum",
    4800: "workstation_locked",
    4801: "workstation_unlocked",
    5140: "share_accessed",
    5145: "share_access_checked",
    5156: "connection_accepted",
    5157: "connection_blocked",
    5158: "bind_privileged",
}


class EvtxParser(LogParser):
    name = "evtx"

    def can_parse(self, filepath: str) -> bool:
        if not HAS_EVTX:
            return False
        return filepath.lower().endswith(".evtx")

    def parse(self, filepath: str) -> Iterator[NormalizedEvent]:
        if not HAS_EVTX:
            return
        try:
            with evtx.Evtx(filepath) as log:
                for record in log.records():
                    event = self._parse_record(record)
                    if event:
                        yield event
        except Exception:
            pass

    def _parse_record(self, record) -> NormalizedEvent | None:
        try:
            xml = record.xml()
            system = record.system()
            event_id = system.event_id
            ts = self._parse_timestamp(system.time_created.isoformat() if hasattr(system, 'time_created') and system.time_created else None)
        except Exception:
            return None

        event_type = _EVENT_ID_MAP.get(event_id, f"event_{event_id}")
        tags = ["evtx", f"eid_{event_id}"]

        user = self._extract_xml(xml, "SubjectUserName")
        domain = self._extract_xml(xml, "SubjectDomainName")
        ip = self._extract_xml(xml, "IpAddress")
        process = self._extract_xml(xml, "ProcessName")
        file_path = self._extract_xml(xml, "ObjectName")
        command = self._extract_xml(xml, "CommandLine")

        if event_id == 4688 and not command:
            command = self._extract_xml(xml, "NewProcessName")

        if ip and ip.startswith("::1"):
            ip = None
        if ip and ip.startswith("127."):
            ip = None

        return NormalizedEvent(
            timestamp=ts, source=self.name, event_type=event_type,
            src_ip=ip, user=user, process=process, command=command,
            file_path=file_path, domain=domain, raw=xml if len(xml) < 10000 else xml[:10000],
            tags=tags, parser_confidence=0.9,
        )

    def _extract_xml(self, xml: str, tag: str) -> str | None:
        import re
        m = re.search(rf"<Data Name=['\"]{tag}['\"]>([^<]+)</Data>", xml)
        return m.group(1).strip() if m and m.group(1).strip() not in ("-", "") else None

    def _parse_timestamp(self, ts_str: str | None) -> datetime | None:
        if not ts_str:
            return None
        try:
            return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except (ValueError, TypeError):
            return None
