from pathlib import Path

from trace_verify.ingest.auth_log import AuthLogParser


DATA_DIR = Path(__file__).parent / "data"


def test_auth_log_parser_can_parse():
    p = AuthLogParser()
    assert p.can_parse("auth.log")
    assert p.can_parse("/var/log/auth.log")
    assert p.can_parse("/var/log/secure")
    assert p.can_parse("authlog")
    assert not p.can_parse("syslog")
    assert not p.can_parse("messages")


def test_auth_log_parses_brute_force():
    p = AuthLogParser()
    events = list(p.parse(str(DATA_DIR / "auth_log_brute.txt")))
    assert len(events) == 30

    for e in events:
        assert e.source == "auth.log"
        assert e.event_type == "ssh_failed_login"
        assert "auth_failure" in e.tags

    ips = {e.src_ip for e in events}
    assert ips == {"192.168.1.100", "10.0.0.50"}

    root_events = [e for e in events if e.user == "root"]
    admin_events = [e for e in events if e.user == "admin"]
    assert len(root_events) == 20
    assert len(admin_events) == 10


def test_auth_log_parses_mixed():
    p = AuthLogParser()
    events = list(p.parse(str(DATA_DIR / "auth_log_mixed.txt")))
    assert len(events) == 10

    types = {e.event_type for e in events}
    assert "ssh_accepted_login" in types
    assert "ssh_failed_login" in types
    assert "sudo_command" in types


def test_auth_log_parses_sudo():
    p = AuthLogParser()
    events = list(p.parse(str(DATA_DIR / "auth_log_sudo.txt")))
    sudo_events = [e for e in events if e.event_type == "sudo_command"]
    assert len(sudo_events) == 2
    assert sudo_events[0].user == "alice"
    assert "passwd" in (sudo_events[0].command or "")


def test_auth_log_parses_reverse_shell():
    p = AuthLogParser()
    events = list(p.parse(str(DATA_DIR / "auth_log_reverse_shell.txt")))
    shell_events = [e for e in events if e.event_type == "sudo_command"]
    assert len(shell_events) == 1
    assert "/dev/tcp/" in (shell_events[0].command or "")
