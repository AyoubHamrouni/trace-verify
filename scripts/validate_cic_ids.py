#!/usr/bin/env python3
"""CIC-IDS-2017 validation harness: run rules against labeled dataset, measure precision/recall.

Usage:
    python scripts/validate_cic_ids.py path/to/CIC-IDS-2017/Thursday-WorkingHours.csv

Output:
    Precision, recall, F1 score per detection rule + overall.
"""

from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from trace_verify.ingest.cic_ids import CicIdsParser
from trace_verify.rules.loader import load_rules
from trace_verify.correlation.engine import CorrelationEngine


def extract_ground_truth(events: list) -> dict[str, set[str]]:
    """Extract ground truth labels from parsed events.

    Returns dict mapping trigger IP -> set of attack labels.
    """
    truth: dict[str, set[str]] = defaultdict(set)
    for e in events:
        for tag in e.tags:
            if tag.startswith("cic_label:"):
                label = tag[10:]
                if label and label.upper() != "BENIGN":
                    ip = e.src_ip or e.dst_ip or "unknown"
                    truth[ip].add(label)
    return truth


def validate_rules(
    engine: CorrelationEngine,
    events: list,
    ground_truth: dict[str, set[str]],
) -> dict:
    """Run rules, compare findings against ground truth.

    Returns dict with per-rule and overall metrics.
    """
    results = engine.run(events)

    rule_metrics: dict[str, dict] = {}
    all_finding_ips: set[str] = set()
    true_positive_ips: set[str] = set()

    for r in results:
        rule_metrics.setdefault(r.rule_name, {
            "tp": 0, "fp": 0, "fn": 0, "total": 0,
        })
        rule_metrics[r.rule_name]["total"] += 1

        for e in r.events:
            ip = e.src_ip or e.dst_ip or "unknown"
            all_finding_ips.add(ip)
            if ip in ground_truth:
                rule_metrics[r.rule_name]["tp"] += 1
                true_positive_ips.add(ip)
            else:
                rule_metrics[r.rule_name]["fp"] += 1

    all_attack_ips = set(ground_truth.keys())

    for ip in all_attack_ips:
        for rule_name in rule_metrics:
            if ip not in all_finding_ips:
                rule_metrics[rule_name]["fn"] += 1

    for rule_name, m in rule_metrics.items():
        tp = m["tp"]
        fp = m["fp"]
        fn = m["fn"]
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
        m["precision"] = round(precision, 3)
        m["recall"] = round(recall, 3)
        m["f1"] = round(f1, 3)

    return {
        "rule_metrics": rule_metrics,
        "total_events": len(events),
        "findings": len(results),
        "attack_ips": len(all_attack_ips),
        "detected_ips": len(true_positive_ips),
        "false_positive_ips": len(all_finding_ips - true_positive_ips),
    }


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <cic_ids_csv_file> [csv_file2 ...]")
        sys.exit(1)

    parser = CicIdsParser()
    all_events = []

    for path in sys.argv[1:]:
        if not Path(path).exists():
            print(f"File not found: {path}", file=sys.stderr)
            continue
        events = list(parser.parse(path))
        print(f"Parsed {len(events)} events from {path}")
        all_events.extend(events)

    if not all_events:
        print("No events parsed.", file=sys.stderr)
        sys.exit(1)

    ground_truth = extract_ground_truth(all_events)
    print(f"Ground truth: {len(ground_truth)} IPs with attacks")
    for ip, labels in sorted(ground_truth.items()):
        print(f"  {ip}: {', '.join(sorted(labels))}")

    rules = load_rules(builtin=True)
    engine = CorrelationEngine(rules)

    metrics = validate_rules(engine, all_events, ground_truth)

    print(f"\n{'='*60}")
    print(f"Validation Results ({metrics['total_events']} events)")
    print(f"{'='*60}")
    print(f"Total findings:    {metrics['findings']}")
    print(f"Attack IPs:        {metrics['attack_ips']}")
    print(f"Detected IPs:      {metrics['detected_ips']}")
    print(f"False positive IPs: {metrics['false_positive_ips']}")
    print()

    print(f"{'Rule':30s} {'Prec':>6s} {'Rec':>6s} {'F1':>6s}")
    print("-" * 50)
    for rule_name, m in sorted(metrics["rule_metrics"].items()):
        print(f"{rule_name:30s} {m['precision']:>6.3f} {m['recall']:>6.3f} {m['f1']:>6.3f}")

    overall_tp = sum(m["tp"] for m in metrics["rule_metrics"].values())
    overall_fp = sum(m["fp"] for m in metrics["rule_metrics"].values())
    overall_fn = sum(m["fn"] for m in metrics["rule_metrics"].values())
    overall_prec = overall_tp / (overall_tp + overall_fp) if (overall_tp + overall_fp) > 0 else 0.0
    overall_rec = overall_tp / (overall_tp + overall_fn) if (overall_tp + overall_fn) > 0 else 0.0
    overall_f1 = 2 * overall_prec * overall_rec / (overall_prec + overall_rec) if (overall_prec + overall_rec) > 0 else 0.0

    print("-" * 50)
    print(f"{'OVERALL':30s} {overall_prec:>6.3f} {overall_rec:>6.3f} {overall_f1:>6.3f}")
    print(f"\nTarget: precision > 0.95 (high-confidence), recall > 0.80")
    print(f"  {'PASS' if overall_prec > 0.95 else 'NEED TUNING'} (precision)")
    print(f"  {'PASS' if overall_rec > 0.80 else 'NEED TUNING'} (recall)")


if __name__ == "__main__":
    main()
