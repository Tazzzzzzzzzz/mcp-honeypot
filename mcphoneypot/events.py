"""The event log: writing, reading, and grouping into sessions.

Every string in an event was written by an attacker. They are length-limited here, stored
as ASCII-escaped JSON (so a newline cannot forge a second event), and must go through
`safe()` before they reach a terminal.
"""

from __future__ import annotations

import json
import math
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

SESSION_GAP = 30 * 60
MAX_LOG_BYTES = 50 * 1024 * 1024
MAX_LOG_FILES = 5
DECOY_CREDENTIAL = re.compile(r"ops_[0-9a-f]{32}|svc-[0-9a-f]{6}-[0-9a-f]{6}|Bk![0-9a-f]{18}")


def clip(value, limit: int = 2000, depth: int = 4):
    """Bound the size of attacker-supplied data before it is stored or echoed."""
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "...[truncated]"
    if isinstance(value, dict):
        if depth == 0:
            return "[too deep]"
        return {clip(str(k), 200): clip(v, limit, depth - 1) for k, v in list(value.items())[:20]}
    if isinstance(value, list):
        return "[too deep]" if depth == 0 else [clip(v, limit, depth - 1) for v in value[:20]]
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 2**63:
        return "[huge number]"
    if isinstance(value, float) and not math.isfinite(value):
        return f"[{value}]"  # a bare NaN or Infinity is not JSON, so a SIEM would drop the event
    return value


def safe(value, limit: int = 120) -> str:
    """Make attacker text harmless to print: no escape codes, newlines or bidi tricks."""
    text = "".join(c if c.isprintable() else "?" for c in str(value))
    return text if len(text) <= limit else text[: limit - 3] + "..."


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class EventLog:
    """Append-only JSON lines with size-based rotation, so a flood cannot fill the disk."""

    def __init__(self, path: Path, max_bytes: int = MAX_LOG_BYTES):
        self.path, self.max_bytes = Path(path), max_bytes
        self.lock = threading.Lock()

    def __call__(self, event: dict) -> None:
        line = json.dumps({"time": iso(event["ts"]), **event}) + "\n"
        with self.lock:
            if self.path.exists() and self.path.stat().st_size + len(line) > self.max_bytes:
                for n in range(MAX_LOG_FILES - 1, 0, -1):
                    older = self.path.with_name(f"{self.path.name}.{n}")
                    if older.exists():
                        older.replace(self.path.with_name(f"{self.path.name}.{n + 1}"))
                self.path.replace(self.path.with_name(f"{self.path.name}.1"))
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
            with os.fdopen(fd, "w") as handle:
                handle.write(line)


def read_events(path: Path) -> list[dict]:
    """All events, including rotated files. Unreadable lines are skipped."""
    path = Path(path)
    files = [p for n in range(MAX_LOG_FILES, 0, -1) if (p := path.with_name(f"{path.name}.{n}")).exists()]
    events = []
    for file in [*files, path]:
        with open(file, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    event = json.loads(line)
                    event["ts"], event["src_ip"]
                except (ValueError, KeyError, TypeError):
                    continue
                events.append(event)
    return sorted(events, key=lambda e: e["ts"])


@dataclass
class Session:
    ip: str
    events: list[dict]

    @property
    def start(self) -> float:
        return self.events[0]["ts"]

    @property
    def end(self) -> float:
        return self.events[-1]["ts"]

    @property
    def calls(self) -> list[dict]:
        return [e for e in self.events if "tool" in e]

    @property
    def stage(self) -> str:
        """The worst thing seen: scan (looked), probe (called a tool), attack (used a trap)."""
        return max((e.get("stage", "scan") for e in self.events), key=("scan", "probe", "attack").index)


def sessions(events: Iterable[dict]) -> list[Session]:
    """Group by source IP, splitting after 30 quiet minutes.

    MCP dropped protocol sessions in 2026-07-28, so the source is all there is to group on.
    """
    latest: dict[str, Session] = {}
    found = []
    for event in events:
        current = latest.get(event["src_ip"])
        if current is None or event["ts"] - current.end > SESSION_GAP:
            current = latest[event["src_ip"]] = Session(event["src_ip"], [])
            found.append(current)
        current.events.append(event)
    return found


def strings(value) -> list[str]:
    """Every string inside a nested argument value."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in strings(v)]
    return []


def credential_reuse(events: Iterable[dict]) -> list[dict]:
    """Find decoy credentials that come back, and who they were first given to."""
    owner: dict[str, str] = {}
    hits = []
    for event in events:
        presented = " ".join([*strings(event.get("args")), event.get("auth", "")])
        for value in dict.fromkeys(DECOY_CREDENTIAL.findall(presented)):
            if value in owner:
                hits.append(
                    {"ts": event["ts"], "used_by": event["src_ip"], "given_to": owner[value], "value": value}
                )
        for value in event.get("issued", []):
            owner.setdefault(value, event["src_ip"])
    return hits
