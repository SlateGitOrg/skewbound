"""Command line: anchors, solve, timeline, order, demo."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from skewbound import render
from skewbound.anchors import RuleError
from skewbound.events import EventError
from skewbound.model import ConfigError
from skewbound.order import Verdict, corrected_inversions, raw_inversions
from skewbound.pipeline import Analysis, analyze, load_dataset
from skewbound.synth import SEED, build_scenario, write_scenario
from skewbound.timeutil import fmt_seconds


def _common(parser: argparse.ArgumentParser, solving: bool = True) -> None:
    parser.add_argument("--data", type=Path, default=Path("."), help="scenario directory")
    parser.add_argument("--logs", type=Path, help="directory of *.jsonl (default DATA/logs)")
    parser.add_argument("--rules", type=Path, help="anchor rule file (default DATA/rules.yaml)")
    parser.add_argument("--config", type=Path, help="host config (default DATA/hosts.yaml)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    if solving:
        parser.add_argument(
            "--drop-conflicts",
            action="store_true",
            help="drop the outlier anchor of each contradiction until the system is feasible",
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skewbound", description="Clock-skew solver for multi-host incident timelines."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("anchors", help="list the causal anchors extracted from the logs")
    _common(p, solving=False)
    p.add_argument("--limit", type=int, help="show at most this many anchors")

    p = sub.add_parser("solve", help="bound every host's clock offset")
    _common(p)
    p.add_argument("--windows", action="store_true", help="also list per-window offsets")

    p = sub.add_parser("timeline", help="the corrected timeline, one interval per event")
    _common(p)
    p.add_argument("--host", help="only this host's events")
    p.add_argument("--limit", type=int, help="show at most this many events")

    p = sub.add_parser("order", help="before / after / undetermined for two events")
    _common(p)
    p.add_argument("event_a")
    p.add_argument("event_b")

    p = sub.add_parser("demo", help="generate the seeded scenario and run the whole pipeline")
    p.add_argument("--out", type=Path, default=Path(".tmp/demo"), help="scenario directory")
    p.add_argument("--seed", type=int, default=SEED)
    p.add_argument("--shuffle", type=int, metavar="SEED", help="shuffle log line order first")
    p.add_argument("--json", action="store_true")
    return parser


def _emit(args: argparse.Namespace, text: str, payload: object) -> None:
    sys.stdout.write(render.dumps(payload) if args.json else text + "\n")


def _warn(analysis: Analysis) -> Analysis:
    for warning in analysis.warnings:
        sys.stderr.write(f"skewbound: warning: {warning}\n")
    return analysis


def _analysis(args: argparse.Namespace) -> Analysis:
    dataset = load_dataset(args.data, args.rules, args.config, args.logs)
    return _warn(analyze(dataset, drop_conflicts=args.drop_conflicts))


def _solve_payload(analysis: Analysis) -> dict:
    return {
        "feasible": analysis.solution.feasible,
        "anchors": len(analysis.anchors),
        "conflicts": [render.conflict_payload(c) for c in analysis.conflicts],
        "dropped": [
            {"anchor": d.anchor_id, "violation_us": d.violation_us} for d in analysis.dropped
        ],
        "hosts": render.host_rows(analysis) if analysis.solution.feasible else [],
        "windows": render.window_rows(analysis) if analysis.solution.feasible else [],
    }


def _cmd_anchors(args: argparse.Namespace) -> int:
    args.drop_conflicts = False
    analysis = _analysis(args)
    payload = [
        {
            "id": a.id,
            "rule": a.rule,
            "before": a.before_event,
            "after": a.after_event,
            "bound_us": a.bound_us,
            "logged_gap_us": a.delta,
        }
        for a in analysis.anchors
    ]
    _emit(args, render.anchors_text(analysis, args.limit), payload)
    return 0


def _infeasible(args: argparse.Namespace, analysis: Analysis) -> int:
    _emit(
        args,
        render.conflicts_text(analysis.conflicts)
        + "\nThe anchors contradict each other; rerun with --drop-conflicts to set outliers aside.",
        _solve_payload(analysis),
    )
    return 2


def _cmd_solve(args: argparse.Namespace) -> int:
    analysis = _analysis(args)
    if analysis.timeline is None:
        return _infeasible(args, analysis)
    text = render.intervals_text(analysis, windows=args.windows)
    if analysis.conflicts:
        text = render.conflicts_text(analysis.conflicts, analysis.dropped) + "\n\n" + text
    _emit(args, text, _solve_payload(analysis))
    return 0


def _cmd_timeline(args: argparse.Namespace) -> int:
    analysis = _analysis(args)
    if analysis.timeline is None:
        return _infeasible(args, analysis)
    entries = [p for p in analysis.timeline.entries() if args.host in (None, p.event.host)]
    if args.limit is not None:
        entries = entries[: args.limit]
    _emit(
        args,
        render.timeline_text(analysis.timeline, args.host, args.limit),
        [render.event_payload(p) for p in entries],
    )
    return 0


def _cmd_order(args: argparse.Namespace) -> int:
    analysis = _analysis(args)
    if analysis.timeline is None:
        return _infeasible(args, analysis)
    timeline = analysis.timeline
    for event_id in (args.event_a, args.event_b):
        if event_id not in timeline:
            sys.stderr.write(f"unknown event id: {event_id}\n")
            return 1
    verdict = timeline.compare(args.event_a, args.event_b)
    a, b = timeline.placed(args.event_a), timeline.placed(args.event_b)
    payload = {
        "a": render.event_payload(a),
        "b": render.event_payload(b),
        "verdict": verdict.value,
    }
    phrase = {
        Verdict.BEFORE: "happened before",
        Verdict.AFTER: "happened after",
        Verdict.UNDETERMINED: "cannot be ordered against",
    }[verdict]
    text = (
        f"{args.event_a}: true time in {render.placed_text(a)}\n"
        f"{args.event_b}: true time in {render.placed_text(b)}\n"
        f"{args.event_a} {phrase} {args.event_b} ({verdict.value})"
    )
    _emit(args, text, payload)
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    scenario = build_scenario(args.seed)
    write_scenario(scenario, args.out, shuffle_seed=args.shuffle)
    dataset = load_dataset(args.out)
    analysis = _warn(analyze(dataset, drop_conflicts=True))
    by_id = {e.id: e for e in dataset.events}
    chain = [by_id[i] for i in scenario.truth["chain"]]
    tampered = scenario.truth["tampered_event"]

    timeline = analysis.timeline
    if timeline is None:
        return _infeasible(args, analysis)
    verdicts = [timeline.compare(chain[i].id, chain[i + 1].id).value for i in range(len(chain) - 1)]
    ws23 = [e for e in dataset.events if e.host == "ws23"][:3]
    ws_verdicts = [timeline.compare(e.id, chain[0].id).value for e in ws23]
    ws_vars = [v for v in analysis.final_model.variables if v.host == "ws23"]
    ws_bounded = bool(ws_vars) and all(analysis.solution.bounds[v].bounded for v in ws_vars)
    ws_reason = (
        "ws23's clock is bounded by anchors"
        if ws_bounded
        else "ws23 is unanchored, so its clock is unconstrained"
    )
    payload = _solve_payload(analysis)
    payload["scenario"] = {
        "seed": args.seed,
        "events": len(dataset.events),
        "hosts": sorted({e.host for e in dataset.events}),
    }
    payload["chain"] = {
        "events": scenario.truth["chain"],
        "raw_order": [e.id for e in sorted(chain, key=lambda e: e.key)],
        "corrected_order": [
            p.event.id
            for p in sorted((timeline.placed(e.id) for e in chain), key=lambda p: p.sort_key)
        ],
        "raw_inversions": [[a.id, b.id] for a, b in raw_inversions(chain)],
        "corrected_inversions": [[a.id, b.id] for a, b in corrected_inversions(chain, timeline)],
        "consecutive": verdicts,
    }
    payload["tampered_event"] = tampered
    payload["unanchored_compare"] = dict(zip((e.id for e in ws23), ws_verdicts, strict=True))
    text = "\n".join(
        [
            f"skewbound demo: seed {args.seed}, {len(dataset.events)} events on "
            f"{len(payload['scenario']['hosts'])} hosts, {len(analysis.anchors)} anchors",
            f"planted anti-forensic edit: {tampered} "
            f"(logged {fmt_seconds(scenario.truth['tamper_shift_us'])} s early)",
            "",
            render.conflicts_text(analysis.conflicts, analysis.dropped),
            "",
            render.intervals_text(analysis, windows=False),
            "",
            render.chain_text(chain, analysis),
            "",
            f"ws23 vs {chain[0].id}: " + ", ".join(sorted(set(ws_verdicts))) + f" ({ws_reason})",
        ]
    )
    _emit(args, text, payload)
    return 0


_COMMANDS = {
    "anchors": _cmd_anchors,
    "solve": _cmd_solve,
    "timeline": _cmd_timeline,
    "order": _cmd_order,
    "demo": _cmd_demo,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _COMMANDS[args.command](args)
    except (EventError, RuleError, ConfigError, FileNotFoundError, yaml.YAMLError) as exc:
        sys.stderr.write(f"skewbound: error: {exc}\n")
        return 1
    except json.JSONDecodeError as exc:  # pragma: no cover - defensive
        sys.stderr.write(f"skewbound: error: {exc}\n")
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
