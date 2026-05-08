# Contributing to trace-verify

## Quick Start

```sh
git clone <repo>
cd trace-verify
python -m venv .venv
source .venv/bin/activate
make install-dev
```

## Development Commands

| Command | Description |
|---|---|
| `make test` | Run all tests |
| `make lint` | Check code style with ruff |
| `make format` | Auto-format code |
| `make typecheck` | Run mypy type checking |
| `make check` | Run all checks (lint + typecheck + test) |
| `make clean` | Remove cache files and artifacts |

## Project Structure

```
trace_verify/
├── __init__.py        # Package version
├── __main__.py        # python -m trace_verify entrypoint
├── main.py            # CLI entrypoint and orchestration
├── ai/                # LLM providers (OpenAI, Anthropic, Gemini, Ollama)
│   ├── factory.py
│   └── providers/
├── config/            # Configuration loading
│   └── settings.py
├── correlation/       # Rule engine, scoring, timeline
│   ├── engine.py
│   ├── scorer.py
│   └── timeline.py
├── entities/          # IP, domain, hash, URL extraction
│   └── extractor.py
├── ingest/            # Log parsers (9 supported formats)
│   ├── base.py
│   ├── auth_log.py
│   └── ...
├── integrations/      # SOC tool connectors (8 tools)
│   ├── base.py
│   ├── factory.py
│   └── ...
├── normalize/         # NormalizedEvent schema
│   └── schema.py
├── output/            # Renderers (text, HTML, STIX 2.1, JSON)
│   ├── cli_renderer.py
│   ├── html_report.py
│   └── stix_export.py
├── rules/             # Detection rules
│   ├── loader.py
│   └── builtin/       # 14 YAML rules
└── store/             # SQLite persistence
    └── sqlite_store.py
```

## Adding a New Log Parser

1. Create `trace_verify/ingest/my_format.py`
2. Extend `LogParser` base class
3. Implement `can_parse()` and `parse()`
4. Register in `trace_verify/ingest/__init__.py`
5. Add to `_get_all_parsers()` in `main.py`
6. Add test fixtures in `tests/data/` and test cases in `tests/test_parsers.py`

## Adding a New Detection Rule

1. Create `trace_verify/rules/builtin/my_rule.yaml`
2. See existing rules for the YAML schema
3. Add tests in `tests/test_rules.py`

## Adding a New SOC Connector

1. Create `trace_verify/integrations/my_tool.py`
2. Extend `SOCConnector` base class
3. The factory auto-registers via the `CONNECTOR_NAME` class attribute
4. Handle missing SDK gracefully (catch ImportError)

## Coding Standards

- Python 3.11+ with type hints
- Follow existing patterns (see: existing parsers, connectors, rules)
- Every finding must link to raw log evidence
- AI enrichment is optional — never make AI a hard dependency
- Tests required for new parsers and rules

## Before Submitting a PR

```sh
make check
```
