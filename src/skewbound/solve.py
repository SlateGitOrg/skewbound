"""Bellman-Ford over the difference-constraint graph.

Feasibility is a negative-cycle check from a virtual source. When feasible, the tightest
interval of every variable ``x`` (with ``x_ref = 0``) is ``[-d(x -> ref), d(ref -> x)]`` where
``d`` is the shortest-path distance over the edges; no path means that side is unbounded.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from skewbound.model import Edge, Model, Variable

INF = math.inf


@dataclass(frozen=True)
class Interval:
    lo: float | int
    hi: float | int

    @property
    def bounded(self) -> bool:
        return self.lo != -INF and self.hi != INF

    @property
    def width(self) -> float | int:
        return self.hi - self.lo

    def contains(self, value: float | int) -> bool:
        return self.lo <= value <= self.hi


@dataclass(frozen=True)
class Solution:
    feasible: bool
    cycle: tuple[Edge, ...]  # a negative cycle, in edge order, when infeasible
    bounds: dict[Variable, Interval]


def find_negative_cycle(size: int, edges: Sequence[Edge]) -> tuple[Edge, ...] | None:
    """Return one negative cycle (as edges, in cycle order) or None if the system is feasible."""
    if size == 0:
        return None
    dist = [0] * size
    pred: list[int | None] = [None] * size
    changed: int | None = None
    for _ in range(size):
        changed = None
        for number, edge in enumerate(edges):
            candidate = dist[edge.src] + edge.weight
            if candidate < dist[edge.dst]:
                dist[edge.dst] = candidate
                pred[edge.dst] = number
                changed = edge.dst
        if changed is None:
            return None
    assert changed is not None
    node = changed
    for _ in range(size):  # walk back until certainly on the cycle
        node = edges[pred[node]].src  # type: ignore[index]
    cycle: list[Edge] = []
    cursor = node
    while True:
        edge = edges[pred[cursor]]  # type: ignore[index]
        cycle.append(edge)
        cursor = edge.src
        if cursor == node:
            break
    cycle.reverse()
    assert sum(e.weight for e in cycle) < 0
    return tuple(cycle)


def shortest_distances(
    size: int, edges: Sequence[Edge], source: int, reverse: bool = False
) -> list[float | int]:
    """Bellman-Ford distances from ``source`` (to it, with ``reverse``). Needs a feasible system."""
    dist: list[float | int] = [INF] * size
    dist[source] = 0
    for _ in range(max(size - 1, 0)):
        changed = False
        for edge in edges:
            src, dst = (edge.dst, edge.src) if reverse else (edge.src, edge.dst)
            if dist[src] != INF and dist[src] + edge.weight < dist[dst]:
                dist[dst] = dist[src] + edge.weight
                changed = True
        if not changed:
            break
    return dist


def bounds_from_edges(size: int, edges: Sequence[Edge], reference: int) -> list[Interval]:
    upper = shortest_distances(size, edges, reference)
    to_ref = shortest_distances(size, edges, reference, reverse=True)
    return [Interval(-to_ref[i], upper[i]) for i in range(size)]


def solve(model: Model) -> Solution:
    cycle = find_negative_cycle(model.size, model.edges)
    if cycle is not None:
        return Solution(False, cycle, {})
    intervals = bounds_from_edges(model.size, model.edges, model.reference)
    return Solution(True, (), dict(zip(model.variables, intervals, strict=True)))
