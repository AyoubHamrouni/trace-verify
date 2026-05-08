from __future__ import annotations

from typing import Optional

from trace_verify.normalize.schema import NormalizedEvent


class TimelineBuilder:
    def build(self, events: list[NormalizedEvent]) -> list[NormalizedEvent]:
        sorted_events = sorted(
            events,
            key=lambda e: e.timestamp if e.timestamp else __import__("datetime").datetime.min,
        )
        return sorted_events
