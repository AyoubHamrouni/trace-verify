from pathlib import Path

from trace_verify.ingest.syslog import SyslogParser
from trace_verify.ingest.auditd import AuditdParser
from trace_verify.ingest.suricata import SuricataParser
from trace_verify.ingest.zeek import ZeekParser
from trace_verify.ingest.json_log import JsonLogParser
from trace_verify.ingest.csv_log import CsvLogParser
from trace_verify.ingest.cic_ids import CicIdsParser


DATA_DIR = Path(__file__).parent / "data"


def test_syslog_parser_can_parse():
    p = SyslogParser()
    assert p.can_parse("syslog")
    assert p.can_parse("/var/log/messages")
    assert p.can_parse("kern.log")
    assert p.can_parse(str(DATA_DIR / "syslog_sample.txt"))
    assert not p.can_parse("auth.log")


def test_syslog_parses_cron():
    p = SyslogParser()
    events = list(p.parse(str(DATA_DIR / "syslog_sample.txt")))
    assert len(events) >= 1
    cron = [e for e in events if e.event_type == "cron_job"]
    assert len(cron) >= 1
    assert cron[0].user == "root"


def test_auditd_can_parse():
    p = AuditdParser()
    assert p.can_parse("audit.log")
    assert p.can_parse("/var/log/audit/audit.log")
    assert p.can_parse(str(DATA_DIR / "auditd_sample.txt"))


def test_auditd_parses_events():
    p = AuditdParser()
    events = list(p.parse(str(DATA_DIR / "auditd_sample.txt")))
    assert len(events) >= 4
    types = {e.event_type for e in events}
    assert "execve" in types
    assert "login" in types or "user_auth" in types


def test_auditd_parses_user_creation():
    p = AuditdParser()
    events = list(p.parse(str(DATA_DIR / "auditd_sample.txt")))
    created = [e for e in events if e.event_type == "user_created"]
    assert len(created) >= 1
    assert created[0].user == "backdoor"


def test_suricata_can_parse():
    p = SuricataParser()
    assert p.can_parse("eve.json")
    assert p.can_parse("/var/log/suricata/eve.json")
    assert p.can_parse(str(DATA_DIR / "suricata_eve.json"))
    assert not p.can_parse("auth.log")


def test_suricata_parses_events():
    p = SuricataParser()
    events = list(p.parse(str(DATA_DIR / "suricata_eve.json")))
    assert len(events) >= 5
    types = {e.event_type for e in events}
    assert "alert_attempted_information_leak" in types
    assert "dns_query" in types
    assert "http_request" in types
    assert "ssh_connection" in types
    assert "tls_handshake" in types


def test_suricata_alert_has_ip():
    p = SuricataParser()
    events = list(p.parse(str(DATA_DIR / "suricata_eve.json")))
    alerts = [e for e in events if "alert" in e.event_type]
    assert len(alerts) >= 1
    assert alerts[0].src_ip == "192.168.1.100"


def test_zeek_can_parse():
    p = ZeekParser()
    assert p.can_parse(str(DATA_DIR / "zeek_conn.log"))
    assert not p.can_parse("auth.log")


def test_zeek_parses_connections():
    p = ZeekParser()
    events = list(p.parse(str(DATA_DIR / "zeek_conn.log")))
    assert len(events) == 2
    assert events[0].src_ip == "192.168.1.100"
    assert events[0].dst_ip == "10.0.0.1"


def test_json_parser_can_parse():
    p = JsonLogParser()
    assert p.can_parse(str(DATA_DIR / "json_log_sample.json"))
    assert not p.can_parse("auth.log")


def test_json_parser_extracts_fields():
    p = JsonLogParser()
    events = list(p.parse(str(DATA_DIR / "json_log_sample.json")))
    assert len(events) == 2
    assert events[0].src_ip == "10.0.0.1"
    assert events[0].dst_port == 443


def test_csv_parser_can_parse():
    p = CsvLogParser()
    assert p.can_parse(str(DATA_DIR / "csv_log_sample.csv"))


def test_csv_parser_extracts_fields():
    p = CsvLogParser()
    events = list(p.parse(str(DATA_DIR / "csv_log_sample.csv")))
    assert len(events) == 3
    assert events[0].src_ip == "192.168.1.1"
    assert events[1].user == "bob"


def test_cic_ids_can_parse():
    p = CicIdsParser()
    assert p.can_parse(str(DATA_DIR / "cic_ids_sample.csv"))
    assert not p.can_parse("auth.log")


def test_cic_ids_parses_events():
    p = CicIdsParser()
    events = list(p.parse(str(DATA_DIR / "cic_ids_sample.csv")))
    assert len(events) == 11
    assert events[0].src_ip == "192.168.1.10"
    assert events[0].dst_ip == "10.0.0.1"
    assert events[0].dst_port == 80
    assert events[0].protocol == "TCP"


def test_cic_ids_labels_attacks():
    p = CicIdsParser()
    events = list(p.parse(str(DATA_DIR / "cic_ids_sample.csv")))
    benign = [e for e in events if e.event_type == "normal_traffic"]
    attacks = [e for e in events if "attack:" in e.event_type]
    assert len(benign) == 4
    assert len(attacks) == 7
    assert any("cic_label:PortScan" in e.tags for e in events if "PortScan" in str(e.tags))
    assert any(e.event_type == "attack:ssh-patator" for e in events)
    assert events[2].dst_port == 445
    assert events[6].src_ip == "203.0.113.50"
