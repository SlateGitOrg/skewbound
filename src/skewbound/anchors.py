"""Causal anchors: pairs of events on two hosts where one provably precedes the other.

An anchor says "``before`` happened before ``after``, by at most ``bound_us``". The rule file
(YAML) picks which built-in kinds to use and may override their bounds or define custom pairs.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path

import yaml

from skewbound.events import Event
from skewbound.timeutil import seconds_to_us


class RuleError(ValueError):
    """An anchor rule file that cannot be used."""


@dataclass(frozen=True)
class AnchorRule:
    name: str
    from_kind: str
    to_kind: str
    match: tuple[str, ...]
    bound_us: int


BUILTIN_RULES: dict[str, AnchorRule] = {
    "net_connect": AnchorRule(
        "net_connect",
        "net_connect",
        "net_accept",
        ("src_ip", "src_port", "dst_ip", "dst_port", "proto"),
        seconds_to_us("0.2"),
    ),
    "smb_write": AnchorRule(
        "smb_write", "smb_write", "file_create", ("path", "sha256"), seconds_to_us("1")
    ),
    "kerberos_tgs": AnchorRule(
        "kerberos_tgs", "kerberos_tgs", "logon", ("ticket_id",), seconds_to_us("5")
    ),
}

_CUSTOM_KEYS = {"name", "from_kind", "to_kind", "match", "bound_s"}


@dataclass(frozen=True)
class Anchor:
    id: str
    rule: str
    before_event: str
    after_event: str
    before_host: str
    after_host: str
    before_ts: int
    after_ts: int
    bound_us: int

    @property
    def delta(self) -> int:
        """Logged time of ``after`` minus logged time of ``before``."""
        return self.after_ts - self.before_ts


def _positive_bound(value: object, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise RuleError(f"{where}: bound_s must be a positive number")
    return seconds_to_us(value)


def parse_rules(data: object) -> list[AnchorRule]:
    if not isinstance(data, dict) or set(data) != {"anchors"}:
        raise RuleError("rule file must be a mapping with a single 'anchors' list")
    entries = data["anchors"]
    if not isinstance(entries, list) or not entries:
        raise RuleError("'anchors' must be a non-empty list")
    rules: list[AnchorRule] = []
    for number, entry in enumerate(entries, start=1):
        where = f"anchors[{number}]"
        if not isinstance(entry, dict):
            raise RuleError(f"{where}: expected a mapping")
        if "kind" in entry:
            unknown = set(entry) - {"kind", "bound_s"}
            if unknown:
                raise RuleError(f"{where}: unknown keys {sorted(unknown)}")
            base = BUILTIN_RULES.get(entry["kind"])
            if base is None:
                raise RuleError(f"{where}: unknown built-in kind {entry['kind']!r}")
            if "bound_s" in entry:
                base = replace(base, bound_us=_positive_bound(entry["bound_s"], where))
            rules.append(base)
            continue
        if set(entry) != _CUSTOM_KEYS:
            raise RuleError(f"{where}: a custom rule needs exactly {sorted(_CUSTOM_KEYS)}")
        match = entry["match"]
        if not isinstance(match, list) or not match or not all(isinstance(m, str) for m in match):
            raise RuleError(f"{where}: match must be a non-empty list of field names")
        rules.append(
            AnchorRule(
                str(entry["name"]),
                str(entry["from_kind"]),
                str(entry["to_kind"]),
                tuple(match),
                _positive_bound(entry["bound_s"], where),
            )
        )
    names = [r.name for r in rules]
    if len(set(names)) != len(names):
        raise RuleError("rule names must be unique")
    return rules


def load_rules(path: Path) -> list[AnchorRule]:
    with Path(path).open(encoding="utf-8") as handle:
        return parse_rules(yaml.safe_load(handle))


def _key(event: Event, fields: tuple[str, ...]) -> str | None:
    if any(name not in event.fields for name in fields):
        return None
    return json.dumps([event.fields[name] for name in fields], sort_keys=True)


def extract_anchors(events: Iterable[Event], rules: Iterable[AnchorRule]) -> list[Anchor]:
    """Match event pairs per rule; see :func:`match_anchors` (this drops the warnings)."""
    return match_anchors(events, rules)[0]


def match_anchors(
    events: Iterable[Event], rules: Iterable[AnchorRule]
) -> tuple[list[Anchor], list[str]]:
    """Match event pairs per rule; a repeated key is matched in order of occurrence.

    Events are taken in their total sort order, so the n-th ``from`` event with a key pairs with
    the n-th ``to`` event with that key. Pairs on one host carry no skew information and are
    skipped. The anchors are sorted by anchor id.

    Pairing by occurrence index is only sound when every ``from`` event of a repeated key has its
    ``to`` event: one missing or extra event shifts every later pair of that key. A key whose
    ``from`` and ``to`` counts differ is therefore reported in the returned warnings (sorted), and
    its surplus events are left unpaired.
    """
    ordered = sorted(events, key=lambda e: e.key)
    anchors: list[Anchor] = []
    warnings: list[str] = []
    for rule in rules:
        sources: dict[str, list[Event]] = defaultdict(list)
        sinks: dict[str, list[Event]] = defaultdict(list)
        for event in ordered:
            if event.kind == rule.from_kind:
                key = _key(event, rule.match)
                if key is not None:
                    sources[key].append(event)
            elif event.kind == rule.to_kind:
                key = _key(event, rule.match)
                if key is not None:
                    sinks[key].append(event)
        for key in sorted(sources.keys() & sinks.keys()):
            if len(sources[key]) != len(sinks[key]):
                warnings.append(
                    f"rule {rule.name}: key {key} has {len(sources[key])} {rule.from_kind} but "
                    f"{len(sinks[key])} {rule.to_kind} events; pairing by occurrence order may "
                    "be shifted"
                )
            for before, after in zip(sources[key], sinks[key], strict=False):
                if before.host == after.host:
                    continue
                anchors.append(
                    Anchor(
                        id=f"{rule.name}:{before.id}>{after.id}",
                        rule=rule.name,
                        before_event=before.id,
                        after_event=after.id,
                        before_host=before.host,
                        after_host=after.host,
                        before_ts=before.ts,
                        after_ts=after.ts,
                        bound_us=rule.bound_us,
                    )
                )
    anchors.sort(key=lambda a: a.id)
    return anchors, warnings
