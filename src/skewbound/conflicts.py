"""Contradictory evidence: negative cycles mapped back to log entries, and conflict dropping."""

from __future__ import annotations

from dataclasses import dataclass

from skewbound.model import Edge, Model
from skewbound.solve import INF, find_negative_cycle, shortest_distances


@dataclass(frozen=True)
class Conflict:
    """A negative cycle: the anchors (and their events) whose bounds cannot all hold."""

    weight: int  # total cycle weight in µs; negative
    anchor_ids: tuple[str, ...]  # in cycle order, without repeats
    event_ids: tuple[str, ...]  # sorted, unique
    hosts: tuple[str, ...]  # sorted, unique


@dataclass(frozen=True)
class Dropped:
    anchor_id: str
    violation_us: int
    conflict: Conflict


def describe_cycle(model: Model, cycle: tuple[Edge, ...]) -> Conflict:
    anchor_ids: list[str] = []
    for edge in cycle:
        if edge.anchor is not None and edge.anchor not in anchor_ids:
            anchor_ids.append(edge.anchor)
    events: set[str] = set()
    hosts: set[str] = set()
    for anchor_id in anchor_ids:
        anchor = model.anchors[anchor_id]
        events.update((anchor.before_event, anchor.after_event))
        hosts.update((anchor.before_host, anchor.after_host))
    return Conflict(
        sum(e.weight for e in cycle),
        tuple(anchor_ids),
        tuple(sorted(events)),
        tuple(sorted(hosts)),
    )


def find_conflicts(model: Model) -> list[Conflict]:
    """Disjoint contradictions: find a negative cycle, set its anchors aside, repeat."""
    conflicts: list[Conflict] = []
    work = model
    while (cycle := find_negative_cycle(work.size, work.edges)) is not None:
        conflict = describe_cycle(work, cycle)
        conflicts.append(conflict)
        work = work.without(conflict.anchor_ids)
    return conflicts


def _violation(rest: Model, full: Model, anchor_id: str) -> int:
    """How far the remaining evidence sits outside the dropped anchor's own bounds (µs).

    ``rest`` is ``full`` without the anchor and must be feasible. 0 means the anchor agrees with
    everything else; a large value means it is the outlier.
    """
    up, down = (e for e in full.edges if e.anchor == anchor_id)  # added as a pair, in this order
    # The anchor allows  -down.weight <= o_dst - o_src <= up.weight  (src = before, dst = after).
    implied_hi = shortest_distances(rest.size, rest.edges, up.src)[up.dst]
    implied_lo = -shortest_distances(rest.size, rest.edges, up.dst)[up.src]
    gap = max(-down.weight - implied_hi, implied_lo - up.weight)
    return 0 if gap == -INF or gap < 0 else int(gap)


def resolve_conflicts(model: Model) -> tuple[Model, list[Dropped]]:
    """Drop anchors until the system is feasible, one leave-one-out decision at a time.

    For the negative cycle found, every anchor on it is tried in turn. Among those whose removal
    makes the whole system feasible, the one with the largest violation wins (ties: smallest
    anchor id). If no single removal is enough (several independent contradictions), the anchor
    whose removal leaves the least negative cycle is dropped and the search continues.
    """
    dropped: list[Dropped] = []
    work = model
    while (cycle := find_negative_cycle(work.size, work.edges)) is not None:
        conflict = describe_cycle(work, cycle)
        restoring: dict[str, int] = {}
        residual: dict[str, int] = {}
        for anchor_id in sorted(conflict.anchor_ids):
            rest = work.without([anchor_id])
            again = find_negative_cycle(rest.size, rest.edges)
            if again is None:
                restoring[anchor_id] = _violation(rest, work, anchor_id)
            else:
                residual[anchor_id] = sum(e.weight for e in again)
        if restoring:
            chosen = min(restoring, key=lambda a: (-restoring[a], a))
            violation = restoring[chosen]
        else:
            chosen = min(residual, key=lambda a: (-residual[a], a))
            violation = 0
        dropped.append(Dropped(chosen, violation, conflict))
        work = work.without([chosen])
    return work, dropped
