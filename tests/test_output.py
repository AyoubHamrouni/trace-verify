from datetime import datetime

from trace_verify.correlation.engine import CorrelationResult
from trace_verify.output.html_report import generate_html_report
from trace_verify.output.stix_export import generate_stix_bundle


def _make_result(rule_name="test_rule", confidence="high", mitre_id="T1110", n_events=2):
    from trace_verify.normalize.schema import NormalizedEvent
    events = [
        NormalizedEvent(
            timestamp=datetime(2026, 5, 15, 8, 12, 0),
            src_ip="192.168.1.100", dst_ip="10.0.0.1",
            event_type="ssh_failed_login", raw="Failed password for root",
            tags=["auth_failure"],
        )
        for _ in range(n_events)
    ]
    return CorrelationResult(
        rule_name=rule_name,
        confidence=confidence,
        mitre_id=mitre_id,
        summary=f"Rule: {rule_name} | Matched {n_events} events",
        events=events,
        raw_evidence=[e.raw for e in events],
        tags=["auth_brute_force"],
        timeline_start=events[0].timestamp,
        timeline_end=events[-1].timestamp,
    )


def test_html_report_generates():
    results = [_make_result("ssh_brute_force", "high", "T1110", 5)]
    html = generate_html_report(
        trigger="192.168.1.100",
        inv_id="test-inv-123",
        event_count=10,
        results=results,
    )
    assert "192.168.1.100" in html
    assert "ssh_brute_force" in html
    assert "HIGH" in html
    assert "T1110" in html
    assert "</html>" in html


def test_html_report_shows_multiple_findings():
    results = [
        _make_result("ssh_brute_force", "high", "T1110", 5),
        _make_result("reverse_shell", "low", "T1059", 1),
    ]
    html = generate_html_report(
        trigger="10.0.0.50", inv_id="inv-456", event_count=6, results=results,
    )
    assert "ssh_brute_force" in html
    assert "reverse_shell" in html
    assert "2 findings" in html.lower() or "Total" in html


def test_html_report_empty_findings():
    html = generate_html_report(
        trigger="10.0.0.1", inv_id="inv-789", event_count=0, results=[],
    )
    assert "</html>" in html


def test_stix_bundle_generates():
    results = [_make_result("ssh_brute_force", "high", "T1110", 3)]
    bundle = generate_stix_bundle(results, "192.168.1.100", "inv-123")
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) >= 2
    types = {o["type"] for o in bundle["objects"]}
    assert "report" in types
    assert "x-ibm-finding" in types


def test_stix_bundle_has_indicator():
    results = [_make_result("brute_force", "high", "T1110", 1)]
    bundle = generate_stix_bundle(results, "192.168.1.100", "inv-123")
    indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert len(indicators) >= 1
    assert "192.168.1.100" in indicators[0]["pattern"]
