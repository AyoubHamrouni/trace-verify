from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional
from uuid import uuid4

from trace_verify.normalize.schema import NormalizedEvent


class SQLiteStore:
    def __init__(self, db_path: str):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: Optional[sqlite3.Connection] = None

    def connect(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.db_path))
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._create_tables()
        return self._conn

    def _create_tables(self) -> None:
        conn = self.connect()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS investigations (
                id TEXT PRIMARY KEY,
                trigger_value TEXT NOT NULL,
                trigger_type TEXT NOT NULL,
                created_at TEXT NOT NULL,
                status TEXT DEFAULT 'open',
                summary TEXT
            );

            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                timestamp TEXT,
                source TEXT,
                event_type TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                user TEXT,
                process TEXT,
                pid INTEGER,
                command TEXT,
                file_path TEXT,
                hash_value TEXT,
                domain TEXT,
                raw TEXT,
                tags TEXT,
                parser_confidence REAL DEFAULT 1.0,
                FOREIGN KEY (investigation_id) REFERENCES investigations(id)
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
                raw, user, command, tags,
                content='events',
                content_rowid='rowid'
            );

            CREATE TABLE IF NOT EXISTS entities (
                id TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                event_id TEXT,
                entity_type TEXT NOT NULL,
                entity_value TEXT NOT NULL,
                FOREIGN KEY (investigation_id) REFERENCES investigations(id),
                FOREIGN KEY (event_id) REFERENCES events(id)
            );

            CREATE TABLE IF NOT EXISTS evidence_groups (
                id TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                confidence TEXT NOT NULL,
                mitre_id TEXT,
                summary TEXT,
                ai_summary TEXT,
                timeline_start TEXT,
                timeline_end TEXT,
                raw_evidence TEXT,
                tags TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (investigation_id) REFERENCES investigations(id)
            );

            CREATE INDEX IF NOT EXISTS idx_events_investigation ON events(investigation_id);
            CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
            CREATE INDEX IF NOT EXISTS idx_entities_investigation ON entities(investigation_id);
            CREATE INDEX IF NOT EXISTS idx_entities_value ON entities(entity_value);
            CREATE INDEX IF NOT EXISTS idx_evidence_investigation ON evidence_groups(investigation_id);
        """)

    def create_investigation(self, trigger_value: str, trigger_type: str) -> str:
        inv_id = str(uuid4())
        conn = self.connect()
        conn.execute(
            "INSERT INTO investigations (id, trigger_value, trigger_type, created_at) VALUES (?, ?, ?, ?)",
            (inv_id, trigger_value, trigger_type, datetime.utcnow().isoformat()),
        )
        conn.commit()
        return inv_id

    def insert_event(self, investigation_id: str, event: NormalizedEvent) -> None:
        conn = self.connect()
        ts = event.timestamp.isoformat() if event.timestamp else None
        tags_json = json.dumps(event.tags)
        cursor = conn.execute(
            """INSERT INTO events (
                id, investigation_id, timestamp, source, event_type,
                src_ip, dst_ip, src_port, dst_port, protocol,
                user, process, pid, command, file_path,
                hash_value, domain, raw, tags, parser_confidence
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event.id, investigation_id, ts, event.source, event.event_type,
                event.src_ip, event.dst_ip, event.src_port, event.dst_port, event.protocol,
                event.user, event.process, event.pid, event.command, event.file_path,
                event.hash_value, event.domain, event.raw, tags_json, event.parser_confidence,
            ),
        )
        conn.execute(
            "INSERT INTO events_fts (rowid, raw, user, command, tags) VALUES (?, ?, ?, ?, ?)",
            (cursor.lastrowid, event.raw, event.user or "", event.command or "", tags_json),
        )
        conn.commit()

    def clear_all(self) -> None:
        conn = self.connect()
        conn.executescript("""
            DELETE FROM events_fts;
            DELETE FROM entities;
            DELETE FROM evidence_groups;
            DELETE FROM events;
            DELETE FROM investigations;
        """)
        conn.commit()

    def insert_entity(self, investigation_id: str, event_id: str, entity_type: str, entity_value: str) -> None:
        conn = self.connect()
        conn.execute(
            "INSERT INTO entities (id, investigation_id, event_id, entity_type, entity_value) VALUES (?, ?, ?, ?, ?)",
            (str(uuid4()), investigation_id, event_id, entity_type, entity_value),
        )

    def insert_evidence_group(
        self, investigation_id: str, rule_name: str, confidence: str,
        mitre_id: Optional[str], summary: str, ai_summary: Optional[str],
        timeline_start: Optional[str], timeline_end: Optional[str],
        raw_evidence: list[str], tags: list[str],
    ) -> str:
        eg_id = str(uuid4())
        conn = self.connect()
        conn.execute(
            """INSERT INTO evidence_groups (
                id, investigation_id, rule_name, confidence, mitre_id,
                summary, ai_summary, timeline_start, timeline_end,
                raw_evidence, tags, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                eg_id, investigation_id, rule_name, confidence, mitre_id,
                summary, ai_summary, timeline_start, timeline_end,
                json.dumps(raw_evidence), json.dumps(tags), datetime.utcnow().isoformat(),
            ),
        )
        conn.commit()
        return eg_id

    def get_events(self, investigation_id: str) -> list[NormalizedEvent]:
        conn = self.connect()
        rows = conn.execute(
            "SELECT * FROM events WHERE investigation_id = ? ORDER BY timestamp",
            (investigation_id,),
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def get_evidence_groups(self, investigation_id: str) -> list[dict]:
        conn = self.connect()
        rows = conn.execute(
            "SELECT * FROM evidence_groups WHERE investigation_id = ?",
            (investigation_id,),
        ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["raw_evidence"] = json.loads(d.get("raw_evidence", "[]"))
            d["tags"] = json.loads(d.get("tags", "[]"))
            result.append(d)
        return result

    def get_investigation(self, investigation_id: str) -> Optional[dict]:
        conn = self.connect()
        row = conn.execute(
            "SELECT * FROM investigations WHERE id = ?", (investigation_id,),
        ).fetchone()
        return dict(row) if row else None

    def _row_to_event(self, row: sqlite3.Row) -> NormalizedEvent:
        e = NormalizedEvent(
            id=row["id"],
            source=row["source"] or "",
            event_type=row["event_type"] or "",
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            src_port=row["src_port"],
            dst_port=row["dst_port"],
            protocol=row["protocol"],
            user=row["user"],
            process=row["process"],
            pid=row["pid"],
            command=row["command"],
            file_path=row["file_path"],
            hash_value=row["hash_value"],
            domain=row["domain"],
            raw=row["raw"] or "",
            tags=json.loads(row["tags"]) if row["tags"] else [],
            parser_confidence=row["parser_confidence"] or 1.0,
        )
        if row["timestamp"]:
            try:
                e.timestamp = datetime.fromisoformat(row["timestamp"])
            except (ValueError, TypeError):
                pass
        return e

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None
