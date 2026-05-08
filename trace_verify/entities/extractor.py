from __future__ import annotations

import re
from typing import Iterator

from trace_verify.normalize.schema import NormalizedEvent


IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")
HASH_RE = re.compile(r"\b([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
URL_RE = re.compile(r"https?://[^\s\"'>]+")
FILEPATH_RE = re.compile(r"(?:/[^\s/]+)+(?:\.[a-zA-Z0-9]+)?")
PORT_RE = re.compile(r"\bport\s+(\d+)\b", re.IGNORECASE)

USERNAME_PATTERNS = [
    re.compile(r"\buser\s+(\S+)", re.IGNORECASE),
    re.compile(r"\bfor\s+(\S+)\s+from\b", re.IGNORECASE),
]


class EntityExtractor:
    def extract(self, event: NormalizedEvent) -> list[tuple[str, str]]:
        entities: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()

        text_sources = [event.raw]
        if event.user:
            text_sources.append(event.user)
        if event.command:
            text_sources.append(event.command)

        for text in text_sources:
            if not text:
                continue

            for ip in IP_RE.findall(text):
                key = ("ip", ip)
                if key not in seen:
                    seen.add(key)
                    entities.append(key)

            for domain in DOMAIN_RE.findall(text):
                if not IP_RE.match(domain):
                    key = ("domain", domain.lower())
                    if key not in seen:
                        seen.add(key)
                        entities.append(key)

            for h in HASH_RE.findall(text):
                t = self._hash_type(h)
                key = (t, h)
                if key not in seen:
                    seen.add(key)
                    entities.append(key)

            for url in URL_RE.findall(text):
                key = ("url", url)
                if key not in seen:
                    seen.add(key)
                    entities.append(key)

            for pattern in USERNAME_PATTERNS:
                m = pattern.search(text)
                if m:
                    val = m.group(1)
                    if not IP_RE.match(val) and len(val) < 64:
                        key = ("user", val)
                        if key not in seen:
                            seen.add(key)
                            entities.append(key)

        if event.src_ip:
            key = ("ip", event.src_ip)
            if key not in seen:
                seen.add(key)
                entities.append(key)

        return entities

    def _hash_type(self, h: str) -> str:
        n = len(h)
        if n == 32:
            return "md5"
        elif n == 40:
            return "sha1"
        elif n == 64:
            return "sha256"
        return "hash"
