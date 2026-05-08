from pathlib import Path

from trace_verify.ingest.auth_log import AuthLogParser
from trace_verify.rules.loader import load_rules
from trace_verify.correlation.engine import CorrelationEngine
from trace_verify.rules.loader import DetectionRule


DATA_DIR = Path(__file__).parent / "data"


def test_brute_force_detected():
    parser = AuthLogParser()
    events = list(parser.parse(str(DATA_DIR / "auth_log_brute.txt")))
    rules = load_rules(builtin=True)
    engine = CorrelationEngine(rules)

    results = engine.run(events, trigger_ip="192.168.1.100")

    brute_force = [r for r in results if r.rule_name == "ssh_brute_force"]
    assert len(brute_force) >= 1
    assert brute_force[0].raw_evidence


def test_brute_force_high_confidence():
    parser = AuthLogParser()
    events = list(parser.parse(str(DATA_DIR / "auth_log_brute.txt")))
    rules = load_rules(builtin=True)
    engine = CorrelationEngine(rules)

    results = engine.run(events, trigger_ip="192.168.1.100")
    brute_force = [r for r in results if r.rule_name == "ssh_brute_force"]
    assert brute_force[0].confidence == "high"


def test_normal_traffic_no_false_positive():
    parser = AuthLogParser()
    events = list(parser.parse(str(DATA_DIR / "auth_log_mixed.txt")))
    rules = load_rules(builtin=True)
    engine = CorrelationEngine(rules)

    results = engine.run(events)
    brute_force = [r for r in results if r.rule_name == "ssh_brute_force"]
    assert len(brute_force) == 0


def test_sudo_escalation_detected():
    parser = AuthLogParser()
    events = list(parser.parse(str(DATA_DIR / "auth_log_sudo.txt")))
    rules = load_rules(builtin=True)
    engine = CorrelationEngine(rules)

    results = engine.run(events)
    sudo = [r for r in results if r.rule_name == "sudo_escalation"]
    assert len(sudo) >= 1


def test_reverse_shell_detected():
    parser = AuthLogParser()
    events = list(parser.parse(str(DATA_DIR / "auth_log_reverse_shell.txt")))
    rules = load_rules(builtin=True)
    engine = CorrelationEngine(rules)

    results = engine.run(events)
    shell = [r for r in results if r.rule_name == "reverse_shell_detected"]
    assert len(shell) >= 1


def test_source_filtering_prevents_wrong_rule_match():
    parser = AuthLogParser()
    events = list(parser.parse(str(DATA_DIR / "auth_log_brute.txt")))
    rules = load_rules(builtin=True)
    engine = CorrelationEngine(rules)

    results = engine.run(events)
    rdp = [r for r in results if r.rule_name == "rdp_brute_force"]
    assert len(rdp) == 0


def test_suppression_removes_low_count_matches():
    rule = DetectionRule({
        "name": "sup_test",
        "sources": ["test"],
        "triggers": [{"pattern": "fail", "field": "raw"}],
        "aggregation": {"group_by": "src_ip", "threshold": 3, "time_window": 60},
        "suppression": [{"pattern": "invalid user", "field": "raw", "condition": "count < 2"}],
        "response": [{"tag": "test"}],
    })
    from trace_verify.normalize.schema import NormalizedEvent
    from datetime import datetime

    events = [
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for root", timestamp=datetime(2024, 1, 1, 0, 0, 0)),
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for root", timestamp=datetime(2024, 1, 1, 0, 0, 5)),
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for root", timestamp=datetime(2024, 1, 1, 0, 0, 10)),
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for invalid user", timestamp=datetime(2024, 1, 1, 0, 0, 15)),
    ]

    engine = CorrelationEngine([rule])
    # 3 valid + 1 suppressed = 3 after suppression → still meets threshold
    results = engine.run(events)
    assert len(results) == 1
    assert results[0].rule_name == "sup_test"


def test_suppression_prevents_finding_when_all_suppressed():
    rule = DetectionRule({
        "name": "sup_all",
        "sources": ["test"],
        "triggers": [{"pattern": "fail", "field": "raw"}],
        "aggregation": {"group_by": "src_ip", "threshold": 3, "time_window": 60},
        "suppression": [{"pattern": "invalid user", "field": "raw", "condition": "count < 5"}],
        "response": [{"tag": "test"}],
    })
    from trace_verify.normalize.schema import NormalizedEvent
    from datetime import datetime

    events = [
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for invalid user", timestamp=datetime(2024, 1, 1, 0, 0, 0)),
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for invalid user", timestamp=datetime(2024, 1, 1, 0, 0, 5)),
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for invalid user", timestamp=datetime(2024, 1, 1, 0, 0, 10)),
    ]

    engine = CorrelationEngine([rule])
    results = engine.run(events)
    assert len(results) == 0  # all suppressed


def test_suppression_no_effect_when_condition_not_met():
    rule = DetectionRule({
        "name": "sup_no_effect",
        "sources": ["test"],
        "triggers": [{"pattern": "fail", "field": "raw"}],
        "aggregation": {"group_by": "src_ip", "threshold": 3, "time_window": 60},
        "suppression": [{"pattern": "invalid user", "field": "raw", "condition": "count < 2"}],
        "response": [{"tag": "test"}],
    })
    from trace_verify.normalize.schema import NormalizedEvent
    from datetime import datetime

    events = [
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for invalid user", timestamp=datetime(2024, 1, 1, 0, 0, 0)),
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for invalid user", timestamp=datetime(2024, 1, 1, 0, 0, 5)),
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for invalid user", timestamp=datetime(2024, 1, 1, 0, 0, 10)),
        NormalizedEvent(source="test", event_type="login", src_ip="10.0.0.1",
                        raw="Failed password for invalid user", timestamp=datetime(2024, 1, 1, 0, 0, 15)),
    ]

    engine = CorrelationEngine([rule])
    # 4 events match suppression "invalid user", condition count < 2 is FALSE (4 >= 2)
    # So no suppression is applied. All 4 events match "fail" trigger, so count=4 >= threshold 3
    results = engine.run(events)
    assert len(results) == 1  # finding created because no suppression applies


def test_eval_suppression_condition():
    from trace_verify.correlation.engine import CorrelationEngine
    engine = CorrelationEngine([])
    assert engine._eval_suppression_condition("count < 3", 2) is True
    assert engine._eval_suppression_condition("count < 3", 3) is False
    assert engine._eval_suppression_condition("count < 5", 0) is True
    assert engine._eval_suppression_condition("count > 3", 5) is True
    assert engine._eval_suppression_condition("count >= 3", 3) is True
    assert engine._eval_suppression_condition("count <= 2", 2) is True
    assert engine._eval_suppression_condition("count == 1", 1) is True
    assert engine._eval_suppression_condition("count != 1", 2) is True
    assert engine._eval_suppression_condition("", 5) is False
    assert engine._eval_suppression_condition("invalid", 5) is False
