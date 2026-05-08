from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class NormalizedEvent:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: Optional[datetime] = None
    source: str = ""
    event_type: str = ""
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    user: Optional[str] = None
    process: Optional[str] = None
    pid: Optional[int] = None
    command: Optional[str] = None
    file_path: Optional[str] = None
    hash_value: Optional[str] = None
    domain: Optional[str] = None
    raw: str = ""
    tags: list[str] = field(default_factory=list)
    parser_confidence: float = 1.0
