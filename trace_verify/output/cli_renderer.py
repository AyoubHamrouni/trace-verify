from __future__ import annotations

import shutil
from datetime import datetime
from typing import Optional

from trace_verify.correlation.engine import CorrelationResult
from trace_verify.normalize.schema import NormalizedEvent


def _color(text: str, color: str, bold: bool = False) -> str:
    colors = {
        "red": "31",
        "green": "32",
        "yellow": "33",
        "blue": "34",
        "magenta": "35",
        "cyan": "36",
        "white": "37",
        "dim": "2",
    }
    code = colors.get(color, "0")
    bold_code = "1;" if bold else ""
    return f"\033[{bold_code}{code}m{text}\033[0m"


def _severity_color(confidence: str) -> str:
    return {"high": "red", "medium": "yellow", "low": "blue"}.get(confidence, "white")


def render_investigation_header(trigger: str, inv_id: str, event_count: int) -> None:
    width = min(shutil.get_terminal_size().columns, 80)
    print("=" * width)
    print(f" trace-verify investigation")
    print(f" Trigger: {_color(trigger, 'cyan', bold=True)}")
    print(f" ID:      {_color(inv_id, 'dim')}")
    print(f" Events:  {event_count}")
    print("=" * width)
    print()


def render_evidence_group(result: CorrelationResult, index: int, max_raw_lines: int = 10) -> None:
    width = min(shutil.get_terminal_size().columns, 80)
    color = _severity_color(result.confidence)

    print(f"{_color(f'[{index}] {result.rule_name}', color, bold=True)}")
    print(f"      Confidence: {_color(result.confidence.upper(), color)}")

    if result.mitre_id:
        print(f"      MITRE: {result.mitre_id}")
    print(f"      Events: {len(result.events)}")
    if result.timeline_start:
        print(f"      Time: {result.timeline_start} -> {result.timeline_end or 'ongoing'}")
    if result.tags:
        print(f"      Tags: {', '.join(result.tags)}")
    print()

    print(f"  {_color('Summary:', 'white', bold=True)}")
    print(f"  {result.summary}")
    print()

    print(f"  {_color('Raw Evidence:', 'white', bold=True)}")
    for i, line in enumerate(result.raw_evidence[:max_raw_lines]):
        print(f"  {_color(f'{i+1:>4}', 'dim')}  {line[:120]}")
    if len(result.raw_evidence) > max_raw_lines:
        print(f"  {_color(f'  ... and {len(result.raw_evidence) - max_raw_lines} more lines', 'dim')}")
    print()

    if result.ai_summary:
        print(f"  {_color('AI Enrichment:', 'magenta', bold=True)}")
        print(f"  {_color(f'[confidence: low]', 'dim')} {result.ai_summary}")
        print()

    print("-" * width)
    print()


def render_investigation_summary(results: list[CorrelationResult]) -> None:
    high = sum(1 for r in results if r.confidence == "high")
    medium = sum(1 for r in results if r.confidence == "medium")
    low = sum(1 for r in results if r.confidence == "low")

    total_events = sum(len(r.events) for r in results)

    print()
    print(f"Investigation complete.")
    print(f"  Findings:    {len(results)}")
    print(f"  High:        {_color(str(high), 'red', bold=True)}")
    print(f"  Medium:      {_color(str(medium), 'yellow')}")
    print(f"  Low:         {_color(str(low), 'blue')}")
    print(f"  Total events: {total_events}")
    print()
