from __future__ import annotations

from typing import Optional

from trace_verify.normalize.schema import NormalizedEvent
from trace_verify.rules.loader import DetectionRule


class Scorer:
    def score(self, events: list[NormalizedEvent], rule: DetectionRule) -> str:
        if not events:
            return "low"

        threshold = rule.aggregation.get("threshold", 0)
        n_events = len(events)

        if threshold > 0 and n_events >= threshold * 2:
            return "high"

        if threshold > 0 and n_events >= threshold:
            return "medium"

        if threshold > 0:
            return "low"

        if n_events >= 3:
            return "medium"

        return "low"
