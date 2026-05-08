from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

import yaml


class DetectionRule:
    def __init__(self, data: dict[str, Any], source_file: str = ""):
        self.name: str = data.get("name", "unnamed")
        self.description: str = data.get("description", "")
        self.mitre_id: Optional[str] = data.get("mitre_id")
        self.confidence: str = data.get("confidence", "medium")
        self.sources: list[str] = data.get("sources", [])
        self.triggers: list[dict] = data.get("triggers", [])
        self.aggregation: dict = data.get("aggregation", {})
        self.suppression: list[dict] = data.get("suppression", [])
        self.response: list[dict] = data.get("response", [])
        self.source_file = source_file

    def matches_event_type(self, event_type: str) -> bool:
        if not self.triggers:
            return True
        for t in self.triggers:
            if "event_type" in t and t["event_type"] == event_type:
                return True
        return False


def load_rules(builtin: bool = True, custom_dirs: Optional[list[str]] = None) -> list[DetectionRule]:
    rules: list[DetectionRule] = []

    if builtin:
        builtin_dir = Path(__file__).parent / "builtin"
        if builtin_dir.exists():
            for fpath in sorted(builtin_dir.glob("*.yaml")):
                rule = _load_rule_file(str(fpath))
                if rule:
                    rules.append(rule)

    if custom_dirs:
        for d in custom_dirs:
            dpath = Path(d).expanduser()
            if dpath.exists():
                for fpath in sorted(dpath.glob("*.yaml")):
                    if fpath.name.startswith("."):
                        continue
                    rule = _load_rule_file(str(fpath))
                    if rule:
                        rules.append(rule)

    return rules


def _load_rule_file(path: str) -> Optional[DetectionRule]:
    try:
        with open(path) as f:
            data = yaml.safe_load(f)
        if data and isinstance(data, dict) and data.get("name"):
            return DetectionRule(data, source_file=path)
    except Exception:
        pass
    return None
