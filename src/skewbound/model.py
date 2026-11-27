"""Offset variables and the difference-constraint graph.

Convention: ``logged = true + offset(host)``. An anchor "A before B by at most L" means
``0 <= true_B - true_A <= L``, i.e. with ``d = logged_B - logged_A``::

    o_B - o_A <= d            (edge A -> B, weight d)
    o_A - o_B <= L - d        (edge B -> A, weight L - d)

An edge ``u -> v`` of weight ``w`` encodes ``x_v - x_u <= w``.

A host given ``drift_ppm_max = rho`` gets one variable per time window of width ``W`` (the offset
at the window midpoint). Inside a window the offset stays within ``rho*W/2`` of that variable, so
each anchor endpoint on such a host widens its constraints by ``rho*W/2``; adjacent windows are
linked by ``|o_w - o_{w+1}| <= rho*W``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import NamedTuple

import yaml

from skewbound.anchors import Anchor
from skewbound.events import Event
from skewbound.timeutil import HOUR_US, ceil_us, parse_ts, seconds_to_us

DEFAULT_WINDOW_US = 6 * HOUR_US
DEFAULT_REFERENCE = "dc01"


class ConfigError(ValueError):
    """A host configuration file that cannot be used."""


@dataclass(frozen=True)
class Config:
    reference: str = DEFAULT_REFERENCE
    window_us: int = DEFAULT_WINDOW_US
    origin_us: int | None = None  # None: earliest logged event, floored to the hour
    drift_ppm: Mapping[str, Fraction] = field(default_factory=dict)

    def with_drift(self, host: str, ppm: int | float | str) -> Config:
        drift = dict(self.drift_ppm)
        drift[host] = Fraction(str(ppm))
        return Config(self.reference, self.window_us, self.origin_us, drift)


def parse_config(data: object) -> Config:
    if data is None:
        return Config()
    if not isinstance(data, dict):
        raise ConfigError("host config must be a mapping")
    unknown = set(data) - {"reference", "window_hours", "origin", "hosts"}
    if unknown:
        raise ConfigError(f"unknown config keys {sorted(unknown)}")
    window = DEFAULT_WINDOW_US
    if "window_hours" in data:
        value = data["window_hours"]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise ConfigError("window_hours must be a positive number")
        window = seconds_to_us(Fraction(str(value)) * 3600)
    origin = None
    if "origin" in data:
        try:
            origin = parse_ts(str(data["origin"]))
        except ValueError as exc:
            raise ConfigError(f"origin: {exc}") from exc
    drift: dict[str, Fraction] = {}
    for host, entry in (data.get("hosts") or {}).items():
        if not isinstance(entry, dict) or set(entry) - {"drift_ppm_max"}:
            raise ConfigError(f"hosts.{host}: only drift_ppm_max is allowed")
        ppm = entry.get("drift_ppm_max", 0)
        if isinstance(ppm, bool) or not isinstance(ppm, (int, float)) or ppm < 0:
            raise ConfigError(f"hosts.{host}: drift_ppm_max must be a number >= 0")
        drift[str(host)] = Fraction(str(ppm))
    return Config(
        reference=str(data.get("reference", DEFAULT_REFERENCE)),
        window_us=window,
        origin_us=origin,
        drift_ppm=drift,
    )


def load_config(path: Path) -> Config:
    with Path(path).open(encoding="utf-8") as handle:
        return parse_config(yaml.safe_load(handle))


@dataclass(frozen=True, order=True)
class Variable:
    """An offset variable: a host (``window`` is None) or a (host, window) pair."""

    host: str
    window: int | None = None

    @property
    def name(self) -> str:
        return self.host if self.window is None else f"{self.host}@{self.window}"


class Edge(NamedTuple):
    src: int
    dst: int
    weight: int
    anchor: str | None  # anchor id, or None for a drift link


@dataclass(frozen=True)
class Model:
    variables: tuple[Variable, ...]
    index: Mapping[Variable, int]
    edges: tuple[Edge, ...]
    anchors: Mapping[str, Anchor]
    reference: int
    origin_us: int
    window_us: int
    slack_us: Mapping[str, int]  # host -> rho*W/2 in µs (0 for hosts with a fixed offset)

    @property
    def size(self) -> int:
        return len(self.variables)

    def variable_for(self, host: str, ts: int) -> Variable:
        if self.slack_us.get(host, 0) == 0:
            return Variable(host)
        return Variable(host, (ts - self.origin_us) // self.window_us)

    def window_midpoint(self, window: int) -> int:
        return self.origin_us + window * self.window_us + self.window_us // 2

    def without(self, anchor_ids: Iterable[str]) -> Model:
        """The same model with some anchors (both of their edges) removed."""
        gone = set(anchor_ids)
        return Model(
            self.variables,
            self.index,
            tuple(e for e in self.edges if e.anchor not in gone),
            {k: v for k, v in self.anchors.items() if k not in gone},
            self.reference,
            self.origin_us,
            self.window_us,
            self.slack_us,
        )


def build_model(events: Iterable[Event], anchors: Iterable[Anchor], config: Config) -> Model:
    events = list(events)
    hosts = sorted({e.host for e in events} | {config.reference})
    origin = config.origin_us
    if origin is None:
        earliest = min((e.ts for e in events), default=0)
        origin = earliest - earliest % HOUR_US
    window = config.window_us

    rho = {h: config.drift_ppm.get(h, Fraction(0)) for h in hosts}
    slack = {h: ceil_us(rho[h] * window / 2 / 1_000_000) for h in hosts}
    link = {h: ceil_us(rho[h] * window / 1_000_000) for h in hosts}

    windows: dict[str, tuple[int, int]] = {}
    for event in events:
        if slack[event.host] and event.host != config.reference:
            w = (event.ts - origin) // window
            lo, hi = windows.get(event.host, (w, w))
            windows[event.host] = (min(lo, w), max(hi, w))

    variables: list[Variable] = []
    for host in hosts:
        if host in windows:
            lo, hi = windows[host]
            variables.extend(Variable(host, w) for w in range(lo, hi + 1))
        else:
            slack[host] = 0
            variables.append(Variable(host))
    variables.sort()
    index = {v: i for i, v in enumerate(variables)}

    edges: list[Edge] = []
    for host, (lo, hi) in sorted(windows.items()):
        for w in range(lo, hi):
            a, b = index[Variable(host, w)], index[Variable(host, w + 1)]
            edges.append(Edge(a, b, link[host], None))
            edges.append(Edge(b, a, link[host], None))

    model = Model(
        tuple(variables),
        index,
        (),
        {},
        index[Variable(config.reference)],
        origin,
        window,
        slack,
    )
    by_id = {a.id: a for a in anchors}
    for anchor_id in sorted(by_id):
        a = by_id[anchor_id]
        u = index[model.variable_for(a.before_host, a.before_ts)]
        v = index[model.variable_for(a.after_host, a.after_ts)]
        widen = slack[a.before_host] + slack[a.after_host]
        edges.append(Edge(u, v, a.delta + widen, a.id))
        edges.append(Edge(v, u, a.bound_us - a.delta + widen, a.id))
    return Model(
        model.variables,
        index,
        tuple(edges),
        by_id,
        model.reference,
        origin,
        window,
        slack,
    )
