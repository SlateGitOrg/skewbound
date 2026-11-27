"""End-to-end analysis: events -> anchors -> model -> conflicts -> intervals -> timeline."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from skewbound.anchors import Anchor, AnchorRule, load_rules, match_anchors
from skewbound.conflicts import Conflict, Dropped, find_conflicts, resolve_conflicts
from skewbound.events import Event, discover_logs, load_events
from skewbound.model import Config, Model, build_model, load_config
from skewbound.order import Timeline
from skewbound.solve import Solution, solve


@dataclass(frozen=True)
class Dataset:
    events: list[Event]
    rules: list[AnchorRule]
    config: Config


@dataclass(frozen=True)
class Analysis:
    dataset: Dataset
    anchors: list[Anchor]
    model: Model  # every anchor
    conflicts: list[Conflict]  # disjoint negative cycles of the full model
    dropped: list[Dropped]  # empty unless conflicts were dropped
    final_model: Model  # the model that was solved
    solution: Solution
    timeline: Timeline | None  # None while the system is still infeasible
    warnings: tuple[str, ...] = ()  # e.g. unequal from/to counts for a repeated key


def load_dataset(
    data: Path,
    rules: Path | None = None,
    config: Path | None = None,
    logs: Path | None = None,
) -> Dataset:
    data = Path(data)
    paths = discover_logs(logs or data / "logs")
    if not paths:
        raise FileNotFoundError(f"no *.jsonl logs found in {logs or data / 'logs'}")
    rules_path = rules or data / "rules.yaml"
    config_path = config or data / "hosts.yaml"
    return Dataset(
        load_events(paths),
        load_rules(rules_path),
        load_config(config_path) if Path(config_path).exists() else Config(),
    )


def analyze(dataset: Dataset, drop_conflicts: bool = False) -> Analysis:
    anchors, warnings = match_anchors(dataset.events, dataset.rules)
    model = build_model(dataset.events, anchors, dataset.config)
    conflicts = find_conflicts(model)
    final, dropped = (model, [])
    if conflicts and drop_conflicts:
        final, dropped = resolve_conflicts(model)
    solution = solve(final)
    timeline = Timeline(dataset.events, final, solution) if solution.feasible else None
    return Analysis(
        dataset, anchors, model, conflicts, dropped, final, solution, timeline, tuple(warnings)
    )
