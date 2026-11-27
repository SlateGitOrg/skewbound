"""Corrected timeline: every event gets a true-time interval; comparisons are three-valued."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum

from skewbound.events import Event
from skewbound.model import Model
from skewbound.solve import INF, Solution


class Verdict(StrEnum):
    BEFORE = "before"
    AFTER = "after"
    UNDETERMINED = "undetermined"

    def flipped(self) -> Verdict:
        if self is Verdict.BEFORE:
            return Verdict.AFTER
        if self is Verdict.AFTER:
            return Verdict.BEFORE
        return self


@dataclass(frozen=True)
class Placed:
    """An event with ``[lo, hi]`` (epoch µs, possibly infinite) bounding its true time."""

    event: Event
    lo: float | int
    hi: float | int

    @property
    def anchored(self) -> bool:
        return self.lo != -INF and self.hi != INF

    @property
    def sort_key(self) -> tuple:
        if self.anchored:
            return (0, self.lo + self.hi, self.event.key)
        return (1, 0, self.event.key)  # unanchored events cannot be placed: listed last


class Timeline:
    def __init__(self, events: Iterable[Event], model: Model, solution: Solution) -> None:
        if not solution.feasible:
            raise ValueError("cannot build a timeline from an infeasible solution")
        self._model = model
        self._placed: dict[str, Placed] = {}
        for event in events:
            interval = solution.bounds[model.variable_for(event.host, event.ts)]
            slack = model.slack_us.get(event.host, 0)
            self._placed[event.id] = Placed(
                event, event.ts - (interval.hi + slack), event.ts - (interval.lo - slack)
            )

    def __contains__(self, event_id: str) -> bool:
        return event_id in self._placed

    def placed(self, event_id: str) -> Placed:
        return self._placed[event_id]

    def entries(self) -> list[Placed]:
        """Events by interval midpoint (best estimate); unanchored events last, by logged time."""
        return sorted(self._placed.values(), key=lambda p: p.sort_key)

    def compare(self, a_id: str, b_id: str) -> Verdict:
        """``before`` / ``after`` only when the two true-time intervals do not overlap.

        Two events on one host with a fixed offset share it, so their logged times order them
        exactly (equal logged times stay undetermined).
        """
        a, b = self._placed[a_id], self._placed[b_id]
        if a.event.host == b.event.host and self._model.slack_us.get(a.event.host, 0) == 0:
            if a.event.ts < b.event.ts:
                return Verdict.BEFORE
            if a.event.ts > b.event.ts:
                return Verdict.AFTER
            return Verdict.UNDETERMINED
        if a.hi < b.lo:
            return Verdict.BEFORE
        if b.hi < a.lo:
            return Verdict.AFTER
        return Verdict.UNDETERMINED


def raw_inversions(chain: Sequence[Event]) -> list[tuple[Event, Event]]:
    """Pairs in true order (earlier, later) whose logged times say the opposite."""
    return [
        (chain[i], chain[j])
        for i in range(len(chain))
        for j in range(i + 1, len(chain))
        if chain[i].key > chain[j].key
    ]


def corrected_inversions(chain: Sequence[Event], timeline: Timeline) -> list[tuple[Event, Event]]:
    """Pairs in true order that the corrected timeline asserts the opposite way."""
    return [
        (chain[i], chain[j])
        for i in range(len(chain))
        for j in range(i + 1, len(chain))
        if timeline.compare(chain[i].id, chain[j].id) is Verdict.AFTER
    ]
