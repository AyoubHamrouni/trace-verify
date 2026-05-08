from pathlib import Path

from trace_verify.rules.loader import load_rules


def test_load_builtin_rules():
    rules = load_rules(builtin=True, custom_dirs=[])
    names = {r.name for r in rules}
    assert "ssh_brute_force" in names
    assert "sudo_escalation" in names
    assert "reverse_shell_detected" in names


def test_builtin_rules_have_required_fields():
    rules = load_rules(builtin=True)
    for r in rules:
        assert r.name
        assert r.description
        assert r.confidence in ("high", "medium", "low")
        assert isinstance(r.triggers, list)


def test_ssh_brute_force_rule():
    rules = load_rules(builtin=True)
    rule = next(r for r in rules if r.name == "ssh_brute_force")
    assert rule.mitre_id == "T1110"
    assert rule.confidence == "high"
    assert rule.aggregation.get("threshold") == 5
    assert rule.aggregation.get("group_by") == "src_ip"


def test_sudo_escalation_rule():
    rules = load_rules(builtin=True)
    rule = next(r for r in rules if r.name == "sudo_escalation")
    assert rule.mitre_id == "T1548"
    assert rule.triggers[0].get("event_type") == "sudo_command"
