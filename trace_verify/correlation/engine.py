from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional

from trace_verify.normalize.schema import NormalizedEvent
from trace_verify.rules.loader import DetectionRule, load_rules
from trace_verify.correlation.timeline import TimelineBuilder
from trace_verify.correlation.scorer import Scorer


class CorrelationResult:
    def __init__(
        self,
        rule_name: str,
        confidence: str,
        mitre_id: Optional[str],
        summary: str,
        events: list[NormalizedEvent],
        raw_evidence: list[str],
        tags: list[str],
        timeline_start: Optional[datetime] = None,
        timeline_end: Optional[datetime] = None,
        ai_summary: Optional[str] = None,
    ):
        self.rule_name = rule_name
        self.confidence = confidence
        self.mitre_id = mitre_id
        self.summary = summary
        self.events = events
        self.raw_evidence = raw_evidence
        self.tags = tags
        self.timeline_start = timeline_start
        self.timeline_end = timeline_end
        self.ai_summary = ai_summary


class CorrelationEngine:
    def __init__(self, rules: Optional[list[DetectionRule]] = None):
        self.rules = rules or load_rules()
        self.scorer = Scorer()
        self.timeline = TimelineBuilder()

    def run(
        self,
        events: list[NormalizedEvent],
        trigger_ip: Optional[str] = None,
    ) -> list[CorrelationResult]:
        results: list[CorrelationResult] = []
        grouped = self._group_by_ip(events)
        grouped_by_user = self._group_by_user(events)

        for rule in self.rules:
            matched_events = self._match_rule(rule, events)
            if not matched_events:
                continue

            if rule.aggregation.get("threshold"):
                threshold = rule.aggregation["threshold"]
                group_by = rule.aggregation.get("group_by", "src_ip")

                if group_by == "user":
                    groups = grouped_by_user
                else:
                    groups = grouped

                any_group_checked = False
                for group_key, group_events in groups.items():
                    if trigger_ip and group_key != trigger_ip:
                        continue
                    filtered = [
                        e for e in group_events
                        if self._source_matches(rule, e)
                        and (rule.matches_event_type(e.event_type)
                           or self._pattern_match(rule, e))
                    ]
                    filtered = self._apply_suppression(rule, filtered)
                    if len(filtered) >= threshold:
                        result = self._build_result(rule, filtered, group_key)
                        results.append(result)
                        any_group_checked = True

                if not any_group_checked and not groups:
                    for event in matched_events:
                        result = self._build_result(rule, [event], None)
                        results.append(result)

            if not rule.aggregation.get("threshold"):
                for event in matched_events:
                    result = self._build_result(rule, [event], None)
                    results.append(result)

        return results

    def _group_by_ip(self, events: list[NormalizedEvent]) -> dict[str, list[NormalizedEvent]]:
        groups: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for e in events:
            ip = e.src_ip or e.dst_ip
            if ip:
                groups[ip].append(e)
        return groups

    def _group_by_user(self, events: list[NormalizedEvent]) -> dict[str, list[NormalizedEvent]]:
        groups: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for e in events:
            if e.user:
                groups[e.user].append(e)
        return groups

    def _apply_suppression(self, rule: DetectionRule, events: list[NormalizedEvent]) -> list[NormalizedEvent]:
        if not rule.suppression:
            return events

        result = list(events)
        for sup in rule.suppression:
            pattern = sup.get("pattern", "")
            if not pattern:
                continue
            field = sup.get("field", "raw")
            condition = sup.get("condition", "")

            matching: list[NormalizedEvent] = []
            for e in result:
                text = getattr(e, field, "") or ""
                if re.search(pattern, text, re.IGNORECASE):
                    matching.append(e)

            if self._eval_suppression_condition(condition, len(matching)):
                result = [e for e in result if e not in matching]

        return result

    @staticmethod
    def _eval_suppression_condition(condition: str, match_count: int) -> bool:
        m = re.match(r"count\s*([<>=!]+)\s*(\d+)", condition.strip())
        if not m:
            return False
        op, val = m.group(1), int(m.group(2))
        if op == "<":
            return match_count < val
        if op == "<=":
            return match_count <= val
        if op == ">":
            return match_count > val
        if op == ">=":
            return match_count >= val
        if op in ("==", "="):
            return match_count == val
        if op == "!=":
            return match_count != val
        return False

    def _match_rule(self, rule: DetectionRule, events: list[NormalizedEvent]) -> list[NormalizedEvent]:
        matched = []
        for event in events:
            if not self._source_matches(rule, event):
                continue
            if rule.matches_event_type(event.event_type):
                if event not in matched:
                    matched.append(event)
            elif self._pattern_match(rule, event):
                if event not in matched:
                    matched.append(event)
        return matched

    def _source_matches(self, rule: DetectionRule, event: NormalizedEvent) -> bool:
        if not rule.sources:
            return True
        return any(s in event.source for s in rule.sources)

    def _pattern_match(self, rule: DetectionRule, event: NormalizedEvent) -> bool:
        for trigger in rule.triggers:
            pattern = trigger.get("pattern", "")
            if not pattern:
                continue
            field = trigger.get("field", "raw")
            text = getattr(event, field, "") or ""
            if re.search(pattern, text, re.IGNORECASE):
                return True
        return False

    def _build_result(
        self, rule: DetectionRule, events: list[NormalizedEvent], ip: Optional[str]
    ) -> CorrelationResult:
        raw_evidence = [e.raw for e in events]
        tags = [t.get("tag", "") for t in rule.response if "tag" in t]

        timeline = self.timeline.build(events)
        confidence = self.scorer.score(events, rule)

        summary_lines = [
            f"Rule: {rule.name}",
            f"Confidence: {confidence}",
        ]
        if ip:
            summary_lines.append(f"Source IP: {ip}")
        summary_lines.append(f"Events matched: {len(events)}")
        if rule.mitre_id:
            summary_lines.append(f"MITRE ATT&CK: {rule.mitre_id}")
        if rule.description:
            summary_lines.append(f"Description: {rule.description}")

        return CorrelationResult(
            rule_name=rule.name,
            confidence=confidence,
            mitre_id=rule.mitre_id,
            summary=" | ".join(summary_lines),
            events=events,
            raw_evidence=raw_evidence,
            tags=tags,
            timeline_start=timeline[0].timestamp if timeline else None,
            timeline_end=timeline[-1].timestamp if timeline else None,
        )
