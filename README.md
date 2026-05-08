# trace-verify

Forensic evidence correlation assistant for SOC analysts. Correlates evidence across log sources with transparent confidence labels — *assists, never decides.*

## Philosophy

- **Every finding links to raw log lines** — the analyst always verifies the reasoning
- **No black-box alerts** — confidence is `high` (pattern match + corroboration), `medium` (pattern match, single source), or `low` (single event or AI)
- **AI is optional enrichment** — summarizes findings, never makes judgment calls
- **Zero cloud dependencies in core** — works fully air-gapped
- **Vendor-agnostic** — supports any log source, any LLM provider, any SOC tool

## Quick start

```sh
pip install trace-verify

# Investigate an IP across log files
trace-verify investigate 192.168.1.100 --logs /var/log/auth.log

# List available detection rules
trace-verify list-rules

# Generate HTML report from previous investigation
trace-verify report <investigation-id> --format html
```

No dependencies required for core functionality. Optional extras:

```sh
pip install trace-verify[openai]      # AI enrichment via OpenAI
pip install trace-verify[elastic]     # Elastic SIEM integration
pip install trace-verify[all]         # everything
```

## Walkthrough: investigating an SSH brute force

Given `/var/log/auth.log` containing:

```
Jan 15 10:00:01 server sshd[1234]: Failed password for root from 192.168.1.100 port 22 ssh2
Jan 15 10:00:02 server sshd[1235]: Failed password for admin from 192.168.1.100 port 22 ssh2
... (repeated 20+ times)
Jan 15 10:00:30 server sshd[1240]: Failed password for invalid user from 192.168.1.100 port 22 ssh2
```

```sh
trace-verify investigate 192.168.1.100 --logs /var/log/auth.log
```

Output:

```
═══════════════════════════════════════════════════════
  Investigation: 192.168.1.100
  ID: a1b2c3d4-...
  Events parsed: 30
═══════════════════════════════════════════════════════

[1] ssh_brute_force ──── Confidence: HIGH
    MITRE ATT&CK: T1110
    Source IP: 192.168.1.100
    Events matched: 25 in 5m 0s

    Evidence:
      Jan 15 10:00:01 server sshd[1234]: Failed password for root from 192.168.1.100...
      Jan 15 10:00:02 server sshd[1235]: Failed password for admin from 192.168.1.100...
      ...

─────────────────────────────────────────────────────
  Findings: 1 (high: 1, medium: 0, low: 0)
  Time span: 5m 0s
─────────────────────────────────────────────────────

To view full report:  trace-verify report a1b2c3d4
To export as STIX:    trace-verify report a1b2c3d4 --format stix
```

## CLI reference

### `investigate <trigger>`

Investigate a trigger value (IP, domain, hash, or username).

| Option | Description |
|--------|-------------|
| `--logs <path>` | Log file or directory (repeatable) |
| `--config <path>` | Config file (default: `./config.yaml`) |
| `--output {text,html,stix}` | Output format |
| `--no-ai` | Disable AI enrichment |

### `report <inv_id>`

Re-render a previous investigation.

| Option | Description |
|--------|-------------|
| `--format {text,html,stix}` | Output format |
| `--config <path>` | Config file |

### `ask <question>`

Query your data in natural language (requires AI provider).

| Option | Description |
|--------|-------------|
| `--inv-id <id>` | Scope question to an investigation |
| `--config <path>` | Config file |

### `list-rules`

List all available detection rules with MITRE ATT&CK mappings and confidence levels.

### `integrations`

Manage SOC tool integrations.

```sh
trace-verify integrations list                   # show all connectors
trace-verify integrations test [--name <name>]   # test connection
trace-verify integrations push <inv> --name <name>  # push findings
```

## Detection rules

12 built-in rules in `trace_verify/rules/builtin/`. Each rule is a YAML file:

```yaml
name: ssh_brute_force
description: Detect SSH brute force via multiple failed logins
mitre_id: T1110
confidence: high
sources:
  - auth.log
  - secure
triggers:
  - pattern: "Failed password for"
    field: raw
aggregation:
  group_by: src_ip
  threshold: 5
  time_window: 300
suppression:
  - pattern: "Failed password for invalid user"
    condition: count < 3
response:
  - tag: auth_brute_force
```

### Built-in rule table

| Rule | MITRE | Confidence | Log Sources |
|------|-------|-----------|-------------|
| SSH brute force | T1110 | high | auth.log, secure |
| RDP brute force | T1110 | high | evtx, syslog |
| Sudo escalation | T1548 | high | auth.log, secure |
| Reverse shell | T1059 | high | auth.log, audit.log |
| C2 beacon | T1071 | medium | zeek, suricata |
| DNS tunnel | T1572 | medium | zeek, suricata |
| Port scan | T1046 | high | suricata, zeek |
| Data exfil | T1048 | medium | zeek, suricata |
| Persistence (cron) | T1053 | medium | syslog, audit.log |
| Binary in temp | T1036 | medium | audit.log, evtx |
| Pass-the-hash | T1550 | medium | evtx |
| Kerberoasting | T1558 | medium | evtx |

## Log parsers

Auto-detected by filename and content sampling. Each parser implements `can_parse()` and `parse()` from the base `LogParser` interface.

| Parser | Detects | Key fields extracted |
|--------|---------|-------------------|
| `AuthLogParser` | `/var/log/auth.log`, `/var/log/secure` | src_ip, user, event_type (ssh_failed_login, sudo_command) |
| `SyslogParser` | syslog, messages, kern.log | user, process, event_type (cron_job, service_event) |
| `AuditdParser` | audit.log | user, process, command, file_path, event_type (execve, user_created) |
| `SuricataParser` | eve.json | src_ip, dst_ip, dst_port, protocol, event_type (alert_*, dns_query) |
| `ZeekParser` | *.log with zeek headers | src_ip, dst_ip, dst_port, protocol, duration |
| `JsonLogParser` | Generic JSON-line logs | Configurable field mapping |
| `CsvLogParser` | Generic CSV exports | Configurable column mapping |
| `EvtxParser` | *.evtx files | user, process, event_id, event_type |
| `CicIdsParser` | CIC-IDS-2017 CSV | src_ip, dst_ip, dst_port, protocol, attack labels |

## Configuration

Default `config.yaml`:

```yaml
log_paths:
  - /var/log/

ais:
  enabled: false
  provider: openai          # openai | anthropic | gemini | ollama | openai_compat
  model: gpt-4o
  api_key: ${AI_API_KEY}    # env var substitution

integrations:
  thehive:
    enabled: false
    url: http://thehive:9000
    api_key: ${THEHIVE_API_KEY}
  elastic:
    enabled: false
    hosts:
      - http://localhost:9200
  misp:
    enabled: false
    url: https://misp.local
    api_key: ${MISP_API_KEY}

store:
  path: ~/.trace-verify/db.sqlite
  ttl_days: 30
```

## AI enrichment (optional)

trace-verify supports any LLM provider through a unified interface:

```sh
trace-verify investigate 192.168.1.100 --logs /var/log/ --no-ai   # disable
trace-verify ask "What is the most common source IP in this investigation?" --inv-id <id>

# With AI enabled (config.yaml):
# ai.enabled: true
# ai.provider: openai
```

AI output is always tagged `[ai:<provider>]` and confidence is set to `low`. The tool works fully without AI — it's enrichment, not a requirement.

Available providers: OpenAI, Anthropic (Claude), Google Gemini, Ollama (local), OpenAI-compatible (Kimi, DeepSeek, Groq, etc.)

## SOC integrations (optional)

Connect to tools your SOC already uses. Each integration is optional and isolated behind a common `SOCConnector` interface.

| Connector | SDK | Push findings | Query/search |
|-----------|-----|---------------|--------------|
| TheHive | `thehive4py` | Alerts with observables → optional case promotion | Alert search |
| MISP | `pymisp` | Events with typed attributes (IP, domain, hash) | Event index search |
| Elastic | `elasticsearch` | Indexed findings | Query string search |
| Splunk | `splunk-sdk` | Indexed events | SPL search |
| Wazuh | `wazuh` | Security alerts | Alert search |
| OpenCTI | `pycti` | Reports with STIX observables | Report list |
| Webhook | *(none)* | JSON POST to any URL | N/A |

```sh
trace-verify integrations list
trace-verify integrations test --name thehive
trace-verify integrations push a1b2c3d4 --name elastic
```

## Output formats

- **text** (default) — colorized CLI output with expandable evidence sections
- **html** — self-contained incident report (no external assets)
- **stix** — STIX 2.1 JSON bundle für MISP/OpenCTI import

## Validation

trace-verify includes a CIC-IDS-2017 validation harness:

```sh
python scripts/validate_cic_ids.py path/to/Thursday-WorkingHours.csv
```

Target: precision > 0.95 on high-confidence findings, recall > 0.80.

## Development

```sh
git clone https://github.com/anomalyco/trace-verify
cd trace-verify
python -m venv .venv && source .venv/bin/activate
pip install -e .
python -m pytest tests/ -v
```

## What trace-verify is NOT

- Not a SIEM (no real-time ingestion, no alerting workflow)
- Not an SOAR (no automated response)
- Not an IDS (no packet capture or live traffic analysis)
- Not a replacement for analyst judgment
- Not a replacement for Wireshark, Velociraptor, or similar investigation tools
