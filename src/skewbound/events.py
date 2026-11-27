"""Per-host JSONL event loader with schema validation and a total sort key.

Sign convention used everywhere in the package: ``logged = true + offset(host)``.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from skewbound.timeutil import parse_ts

_KEYS = frozenset({"id", "host", "ts", "kind", "fields"})


class EventError(ValueError):
    """A log line that does not satisfy the event schema."""


@dataclass(frozen=True)
class Event:
    id: str
    host: str
    ts: int  # logged time, epoch microseconds
    kind: str
    fields: Mapping[str, Any]

    @property
    def key(self) -> tuple[int, str, str]:
        """Total order: logged time, then host, then id (ids are unique)."""
        return (self.ts, self.host, self.id)


def parse_event(obj: object, where: str = "event") -> Event:
    if not isinstance(obj, dict):
        raise EventError(f"{where}: expected a JSON object")
    missing = _KEYS - obj.keys()
    extra = obj.keys() - _KEYS
    if missing:
        raise EventError(f"{where}: missing keys {sorted(missing)}")
    if extra:
        raise EventError(f"{where}: unexpected keys {sorted(extra)}")
    for name in ("id", "host", "kind"):
        value = obj[name]
        if not isinstance(value, str) or not value:
            raise EventError(f"{where}: {name} must be a non-empty string")
    if not isinstance(obj["fields"], dict):
        raise EventError(f"{where}: fields must be an object")
    try:
        ts = parse_ts(obj["ts"])
    except ValueError as exc:
        raise EventError(f"{where}: {exc}") from exc
    return Event(obj["id"], obj["host"], ts, obj["kind"], obj["fields"])


def load_events(paths: Iterable[Path]) -> list[Event]:
    """Read JSONL files; return events sorted by ``Event.key``. Duplicate ids are an error."""
    events: list[Event] = []
    seen: dict[str, str] = {}
    for path in paths:
        with Path(path).open(encoding="utf-8") as handle:
            for number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                where = f"{Path(path).name}:{number}"
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise EventError(f"{where}: invalid JSON ({exc.msg})") from exc
                event = parse_event(obj, where)
                if event.id in seen:
                    raise EventError(
                        f"{where}: duplicate event id {event.id!r} (first at {seen[event.id]})"
                    )
                seen[event.id] = where
                events.append(event)
    events.sort(key=lambda e: e.key)
    return events


def discover_logs(directory: Path) -> list[Path]:
    """All ``*.jsonl`` files of a directory, in name order."""
    return sorted(Path(directory).glob("*.jsonl"))
