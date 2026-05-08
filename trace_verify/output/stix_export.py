from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any


def generate_stix_bundle(
    results: list,
    trigger: str,
    inv_id: str,
) -> dict[str, Any]:
    objects: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    # Report object
    report = {
        "type": "report",
        "id": f"report--{uuid.uuid4()}",
        "name": f"trace-verify Investigation: {trigger}",
        "description": f"Investigation of {trigger} - {len(results)} findings",
        "published": now,
        "created": now,
        "modified": now,
        "report_types": ["incident-response"],
        "object_refs": [],
    }
    objects.append(report)

    for r in results:
        finding_id = f"x-ibm-finding--{uuid.uuid4()}"
        finding = {
            "type": "x-ibm-finding",
            "id": finding_id,
            "name": r.rule_name,
            "description": r.summary[:500],
            "created": now,
            "modified": now,
            "confidence": _stix_confidence(r.confidence),
            "severity": _stix_severity(r.confidence),
            "labels": r.tags,
            "attribute_type": "correlation",
        }
        if r.mitre_id:
            finding["kill_chain_phases"] = [
                {
                    "kill_chain_name": "mitre-attack",
                    "phase_name": r.mitre_id.lower().replace(".", "-"),
                }
            ]
        objects.append(finding)
        report["object_refs"].append(finding_id)

        for event in r.events:
            observed_id = f"observed-data--{uuid.uuid4()}"
            observed = {
                "type": "observed-data",
                "id": observed_id,
                "created": now,
                "modified": now,
                "first_observed": event.timestamp.isoformat() if event.timestamp else now,
                "last_observed": event.timestamp.isoformat() if event.timestamp else now,
                "number_observed": 1,
                "objects": {
                    "0": {
                        "type": "x-observed-event",
                        "source": event.source,
                        "event_type": event.event_type,
                        "raw": event.raw[:500],
                    }
                },
            }

            if event.src_ip:
                ip_id = f"ipv4-addr--{uuid.uuid4()}"
                observed["objects"]["1"] = {
                    "type": "ipv4-addr",
                    "value": event.src_ip,
                }
                observed["objects"]["0"]["src_ref"] = "1"

            if event.dst_ip:
                ip_id = f"ipv4-addr--{uuid.uuid4()}"
                observed["objects"]["2"] = {
                    "type": "ipv4-addr",
                    "value": event.dst_ip,
                }
                observed["objects"]["0"]["dst_ref"] = "2"

            if event.domain:
                domain_id = f"domain-name--{uuid.uuid4()}"
                observed["objects"]["3"] = {
                    "type": "domain-name",
                    "value": event.domain,
                }
                observed["objects"]["0"].setdefault("domain_refs", []).append("3")

            objects.append(observed)
            report["object_refs"].append(observed_id)

        # Indicator from finding
        if r.events and (r.events[0].src_ip or r.events[0].domain):
            indicator_id = f"indicator--{uuid.uuid4()}"
            target = r.events[0].src_ip or r.events[0].domain
            indicator = {
                "type": "indicator",
                "id": indicator_id,
                "name": f"{r.rule_name} indicator",
                "pattern": f"[ipv4-addr:value = '{target}']" if r.events[0].src_ip else f"[domain-name:value = '{target}']",
                "pattern_type": "stix",
                "created": now,
                "modified": now,
                "valid_from": now,
                "labels": r.tags,
                "indicator_types": ["malicious-activity"],
            }
            objects.append(indicator)
            report["object_refs"].append(indicator_id)

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
    return bundle


def _stix_confidence(conf: str) -> int:
    return {"high": 95, "medium": 60, "low": 25}.get(conf, 50)


def _stix_severity(conf: str) -> str:
    return {"high": "high", "medium": "medium", "low": "low"}.get(conf, "medium")


def export_stix(results: list, trigger: str, inv_id: str, filepath: str) -> None:
    bundle = generate_stix_bundle(results, trigger, inv_id)
    with open(filepath, "w") as f:
        json.dump(bundle, f, indent=2, default=str)
