from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from trace_verify.config.settings import load_config
from trace_verify.entities.extractor import EntityExtractor
from trace_verify.rules.loader import load_rules
from trace_verify.correlation.engine import CorrelationEngine
from trace_verify.store.sqlite_store import SQLiteStore
from trace_verify.output.cli_renderer import (
    render_investigation_header,
    render_evidence_group,
    render_investigation_summary,
)
from trace_verify.output.html_report import generate_html_report
from trace_verify.output.stix_export import export_stix
from trace_verify.ai.factory import create_provider
from trace_verify.integrations.factory import create_connector, get_available_connectors


def _get_all_parsers():
    from trace_verify.ingest.auth_log import AuthLogParser
    from trace_verify.ingest.syslog import SyslogParser
    from trace_verify.ingest.auditd import AuditdParser
    from trace_verify.ingest.suricata import SuricataParser
    from trace_verify.ingest.zeek import ZeekParser
    from trace_verify.ingest.json_log import JsonLogParser
    from trace_verify.ingest.csv_log import CsvLogParser
    from trace_verify.ingest.evtx import EvtxParser
    from trace_verify.ingest.cic_ids import CicIdsParser
    return [
        CicIdsParser(),
        AuthLogParser(),
        SyslogParser(),
        AuditdParser(),
        SuricataParser(),
        ZeekParser(),
        JsonLogParser(),
        CsvLogParser(),
        EvtxParser(),
    ]


def investigate(
    trigger: str,
    log_paths: list[str],
    config_path: Optional[str] = None,
    no_ai: bool = False,
    output_format: str = "text",
    custom_rules_dirs: Optional[list[str]] = None,
    time_range: Optional[tuple[Optional[str], Optional[str]]] = None,
) -> str:
    config = load_config(config_path)

    store_path = config.get("store", {}).get("path", "~/.trace-verify/db.sqlite")
    store = SQLiteStore(store_path)

    rules_dirs = config.get("rules", {}).get("custom_dirs", [])
    if custom_rules_dirs:
        rules_dirs = list(set(list(rules_dirs) + custom_rules_dirs))

    rules = load_rules(
        builtin=config.get("rules", {}).get("builtin", True),
        custom_dirs=rules_dirs,
    )

    engine = CorrelationEngine(rules)
    extractor = EntityExtractor()
    parsers = _get_all_parsers()

    inv_id = store.create_investigation(trigger, _detect_trigger_type(trigger))

    event_count = 0
    for log_path in log_paths:
        p = Path(log_path)
        if p.is_file():
            files = [p]
        elif p.is_dir():
            files = sorted(p.glob("*"))
        else:
            continue

        for f in files:
            parser = _detect_parser(f, parsers)
            if not parser:
                continue
            try:
                for event in parser.parse(str(f)):
                    store.insert_event(inv_id, event)
                    for etype, evalue in extractor.extract(event):
                        store.insert_entity(inv_id, event.id, etype, evalue)
                    event_count += 1
            except Exception as e:
                print(f"Error parsing {f}: {e}", file=sys.stderr)

    events = store.get_events(inv_id)

    if time_range:
        time_start, time_end = time_range
        if time_start:
            try:
                ts_start = datetime.fromisoformat(time_start)
                events = [e for e in events if e.timestamp and e.timestamp >= ts_start]
            except ValueError:
                pass
        if time_end:
            try:
                ts_end = datetime.fromisoformat(time_end)
                events = [e for e in events if e.timestamp and e.timestamp <= ts_end]
            except ValueError:
                pass

    results = engine.run(events, trigger_ip=trigger if _is_ip(trigger) else None)

    provider = None
    if not no_ai:
        provider = create_provider(config.get("ai", {}))
    if provider and provider.check_available():
        for i, r in enumerate(results):
            evidence_text = "\n".join(r.raw_evidence[:20])
            summary = provider.summarize(r.rule_name, evidence_text, r.confidence)
            r.ai_summary = summary

    if output_format == "text":
        render_investigation_header(trigger, inv_id, event_count)
        for i, result in enumerate(results, 1):
            render_evidence_group(result, i)

        if not results:
            print("No findings.")
        else:
            render_investigation_summary(results)

        print(f"To view full report:  trace-verify report {inv_id}")
        print(f"To export as STIX:    trace-verify report {inv_id} --format stix")
    elif output_format == "html":
        html = generate_html_report(trigger, inv_id, event_count, results)
        out_path = f"report_{trigger}.html"
        Path(out_path).write_text(html)
        print(f"Report written to {out_path}")
    elif output_format == "stix":
        out_path = f"report_{trigger}.json"
        export_stix(results, trigger, inv_id, out_path)
        print(f"STIX bundle written to {out_path}")
    elif output_format == "json":
        data = _build_json_output(trigger, inv_id, event_count, results)
        out_path = f"report_{trigger}.json"
        Path(out_path).write_text(json.dumps(data, indent=2, default=str))
        print(f"JSON report written to {out_path}")

    store.close()
    return inv_id


def report(inv_id: str, output_format: str, config_path: Optional[str] = None) -> None:
    config = load_config(config_path)
    store_path = config.get("store", {}).get("path", "~/.trace-verify/db.sqlite")
    store = SQLiteStore(store_path)

    inv = store.get_investigation(inv_id)
    if not inv:
        print(f"Investigation {inv_id} not found.", file=sys.stderr)
        store.close()
        return

    events = store.get_events(inv_id)
    rules = load_rules(
        builtin=config.get("rules", {}).get("builtin", True),
        custom_dirs=config.get("rules", {}).get("custom_dirs"),
    )
    engine = CorrelationEngine(rules)
    results = engine.run(events, trigger_ip=inv["trigger_value"] if _is_ip(inv["trigger_value"]) else None)

    if output_format == "html":
        html = generate_html_report(
            inv["trigger_value"], inv_id, len(events), results,
        )
        out_path = f"report_{inv_id[:8]}.html"
        Path(out_path).write_text(html)
        print(f"Report written to {out_path}")
    elif output_format == "stix":
        out_path = f"report_{inv_id[:8]}.json"
        export_stix(results, inv["trigger_value"], inv_id, out_path)
        print(f"STIX bundle written to {out_path}")
    elif output_format == "json":
        data = _build_json_output(inv["trigger_value"], inv_id, len(events), results)
        out_path = f"report_{inv_id[:8]}.json"
        Path(out_path).write_text(json.dumps(data, indent=2, default=str))
        print(f"JSON report written to {out_path}")
    else:
        render_investigation_header(inv["trigger_value"], inv_id, len(events))
        for i, result in enumerate(results, 1):
            render_evidence_group(result, i)
        if results:
            render_investigation_summary(results)
        else:
            print("No findings.")

    store.close()


def _detect_trigger_type(trigger: str) -> str:
    if _is_ip(trigger):
        return "ip"
    if "." in trigger:
        return "domain"
    if len(trigger) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in trigger):
        return "hash"
    return "text"


def _is_ip(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def _build_json_output(
    trigger: str, inv_id: str, event_count: int, results: list,
) -> dict[str, Any]:
    return {
        "tool": "trace-verify",
        "version": "0.1.0",
        "investigation": {
            "id": inv_id,
            "trigger": trigger,
            "events_parsed": event_count,
            "findings_count": len(results),
        },
        "findings": [
            {
                "rule_name": r.rule_name,
                "confidence": r.confidence,
                "mitre_id": r.mitre_id,
                "summary": r.summary,
                "tags": r.tags,
                "ai_summary": r.ai_summary,
                "event_count": len(r.events),
                "timeline_start": r.timeline_start.isoformat() if r.timeline_start else None,
                "timeline_end": r.timeline_end.isoformat() if r.timeline_end else None,
                "raw_evidence": r.raw_evidence,
            }
            for r in results
        ],
    }


def _detect_parser(filepath: Path, parsers: list) -> object | None:
    for parser in parsers:
        if parser.can_parse(str(filepath)):
            return parser

    for parser in parsers:
        try:
            sample = list(parser.parse(str(filepath)))
            if sample:
                return parser
        except Exception:
            continue
    return None


def cli() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="trace-verify — Forensic Evidence Correlation Assistant",
    )
    sub = parser.add_subparsers(dest="command")

    inv_cmd = sub.add_parser("investigate", help="Investigate a trigger (IP, domain, hash)")
    inv_cmd.add_argument("trigger", help="IP, domain, hash, or username to investigate")
    inv_cmd.add_argument("--logs", nargs="+", default=[], help="Log file(s) or directory(ies)")
    inv_cmd.add_argument("--config", help="Path to config file")
    inv_cmd.add_argument("--no-ai", action="store_true", help="Disable AI enrichment")
    inv_cmd.add_argument("--output", choices=["text", "html", "stix", "json"], default="text")
    inv_cmd.add_argument("--rules", nargs="+", default=[], help="Custom rules directory(ies)")
    inv_cmd.add_argument("--time-start", help="Filter events after this timestamp (ISO 8601)")
    inv_cmd.add_argument("--time-end", help="Filter events before this timestamp (ISO 8601)")

    report_cmd = sub.add_parser("report", help="Generate report from previous investigation")
    report_cmd.add_argument("inv_id", help="Investigation ID")
    report_cmd.add_argument("--config", help="Path to config file")
    report_cmd.add_argument("--format", choices=["text", "html", "stix", "json"], default="text", dest="output_format")

    ask_cmd = sub.add_parser("ask", help="Ask a natural language question (requires AI provider)")
    ask_cmd.add_argument("question", help="Your question about the investigation")
    ask_cmd.add_argument("--inv-id", help="Optional investigation ID for context")
    ask_cmd.add_argument("--config", help="Path to config file")

    sub.add_parser("list-rules", help="List available detection rules")

    int_cmd = sub.add_parser("integrations", help="Manage SOC tool integrations")
    int_sub = int_cmd.add_subparsers(dest="int_command")
    int_list = int_sub.add_parser("list", help="List configured integrations")
    int_list.add_argument("--config", help="Path to config file")
    int_test = int_sub.add_parser("test", help="Test all configured integrations")
    int_test.add_argument("--config", help="Path to config file")
    int_test.add_argument("--name", help="Test only a specific integration")
    int_push = int_sub.add_parser("push", help="Push findings to an integration")
    int_push.add_argument("--config", help="Path to config file")
    int_push.add_argument("inv_id", help="Investigation ID to push")
    int_push.add_argument("--name", required=True, help="Integration name (thehive, misp, elastic, etc.)")

    args = parser.parse_args()

    if args.command == "investigate":
        log_paths = args.logs
        if not log_paths:
            config = load_config(args.config)
            log_paths = config.get("log_paths", [])
        if not log_paths:
            print("No log paths specified. Provide --logs or configure log_paths in config.yaml", file=sys.stderr)
            sys.exit(1)
        time_range = None
        if args.time_start or args.time_end:
            time_range = (args.time_start, args.time_end)
        investigate(args.trigger, log_paths, args.config, args.no_ai, args.output,
                    custom_rules_dirs=args.rules or None, time_range=time_range)
    elif args.command == "report":
        report(args.inv_id, args.output_format, args.config)
    elif args.command == "ask":
        config = load_config(args.config)
        provider = create_provider(config.get("ai", {}))
        if not provider or not provider.check_available():
            print("AI provider not available. Check your config and API key.", file=sys.stderr)
            sys.exit(1)
        context = ""
        if args.inv_id:
            store_path = config.get("store", {}).get("path", "~/.trace-verify/db.sqlite")
            store = SQLiteStore(store_path)
            events = store.get_events(args.inv_id)
            store.close()
            context = "\n".join(e.raw[:200] for e in events[:50])
        answer = provider.ask(args.question, context)
        print(answer)
    elif args.command == "list-rules":
        rules = load_rules()
        for r in rules:
            print(f"{r.name:30s} {r.mitre_id or '':10s} {r.confidence}")
    elif args.command == "integrations":
        config = load_config(args.config)
        int_config = config.get("integrations", {})
        available = get_available_connectors()

        if args.int_command == "list":
            print(f"{'Name':20s} {'Enabled':10s} {'Type':20s}")
            print("-" * 50)
            for name in sorted(available):
                cfg = int_config.get(name, {})
                enabled = "yes" if cfg.get("enabled", False) else "no"
                print(f"{name:20s} {enabled:10s} {available[name]:20s}")

        elif args.int_command == "test":
            names_to_test = [args.name] if args.name else sorted(available)
            for name in names_to_test:
                cfg = int_config.get(name, {})
                conn = create_connector(name, cfg)
                if not conn:
                    print(f"{name:20s} — disabled or unavailable")
                    continue
                ok = conn.test_connection()
                status = "OK" if ok else "FAIL"
                print(f"{name:20s} — {status}")

        elif args.int_command == "push":
            name = args.name
            cfg = int_config.get(name, {})
            conn = create_connector(name, cfg)
            if not conn:
                print(f"Integration '{name}' not available or disabled.", file=sys.stderr)
                sys.exit(1)

            store_path = config.get("store", {}).get("path", "~/.trace-verify/db.sqlite")
            store = SQLiteStore(store_path)
            inv = store.get_investigation(args.inv_id)
            if not inv:
                print(f"Investigation {args.inv_id} not found.", file=sys.stderr)
                store.close()
                sys.exit(1)

            events = store.get_events(args.inv_id)
            rules = load_rules(
                builtin=config.get("rules", {}).get("builtin", True),
                custom_dirs=config.get("rules", {}).get("custom_dirs"),
            )
            engine = CorrelationEngine(rules)
            results = engine.run(events, trigger_ip=inv["trigger_value"] if _is_ip(inv["trigger_value"]) else None)
            store.close()

            pushed = 0
            for result in results:
                finding = {
                    "id": args.inv_id,
                    "rule_name": result.rule_name,
                    "confidence": result.confidence,
                    "mitre_id": result.mitre_id,
                    "summary": result.summary,
                    "ai_summary": result.ai_summary,
                    "events": [{"src_ip": e.src_ip, "dst_ip": e.dst_ip, "domain": e.domain, "hash_value": e.hash_value} for e in result.events],
                    "raw_evidence": result.raw_evidence,
                    "tags": result.tags,
                    "timeline_start": result.timeline_start.isoformat() if result.timeline_start else None,
                    "timeline_end": result.timeline_end.isoformat() if result.timeline_end else None,
                }
                ext_id = conn.push_finding(finding)
                if ext_id:
                    print(f"Pushed {result.rule_name} → {ext_id}")
                    pushed += 1
                else:
                    print(f"Failed to push {result.rule_name}")

            print(f"Pushed {pushed}/{len(results)} findings to {name}")
        else:
            int_cmd.print_help()
    else:
        parser.print_help()


if __name__ == "__main__":
    cli()
