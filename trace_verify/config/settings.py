from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

import yaml


def load_config(path: Optional[str] = None) -> dict[str, Any]:
    paths_to_try = []
    if path:
        paths_to_try.append(Path(path))
    paths_to_try.extend([
        Path("config.yaml"),
        Path.home() / ".trace-verify" / "config.yaml",
    ])

    config: dict[str, Any] = {
        "log_paths": [],
        "parsers": {},
        "rules": {"builtin": True, "custom_dirs": []},
        "ai": {"enabled": False, "provider": "openai"},
        "integrations": {
            "thehive": {"enabled": False, "url": "", "api_key": "", "create_case": True, "severity_map": {"high": 3, "medium": 2, "low": 1}},
            "cortex": {"enabled": False, "url": "", "api_key": ""},
            "misp": {"enabled": False, "url": "", "api_key": "", "ssl": True, "sharing_group": 1, "publish": False},
            "elastic": {"enabled": False, "hosts": ["http://localhost:9200"], "api_key": "", "indices": ["logs-*"]},
            "splunk": {"enabled": False, "host": "localhost", "port": 8089, "username": "", "password": ""},
            "wazuh": {"enabled": False, "url": "", "api_key": ""},
            "opencti": {"enabled": False, "url": "", "api_key": ""},
            "webhook": {"enabled": False, "url": "", "headers": {}},
        },
        "store": {"path": "~/.trace-verify/db.sqlite", "ttl_days": 30},
        "output": {"default_format": "text", "colorize": True, "max_evidence_lines": 50},
    }

    for candidate in paths_to_try:
        if candidate.exists():
            with open(candidate) as f:
                loaded = yaml.safe_load(f)
                if loaded:
                    _deep_merge(config, loaded)
            break

    _resolve_env_vars(config)
    config["store"]["path"] = str(
        Path(config["store"]["path"]).expanduser()
    )
    return config


def _deep_merge(base: dict, override: dict) -> None:
    for key, value in override.items():
        if key in base and isinstance(base[key], dict) and isinstance(value, dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value


def _resolve_env_vars(config: Any) -> None:
    if isinstance(config, dict):
        for key, value in config.items():
            if isinstance(value, str) and value.startswith("${") and value.endswith("}"):
                env_key = value[2:-1]
                config[key] = os.environ.get(env_key, "")
            else:
                _resolve_env_vars(value)
    elif isinstance(config, list):
        for item in config:
            _resolve_env_vars(item)
