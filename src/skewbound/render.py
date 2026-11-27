"""Text tables and JSON payloads; output depends only on the analysis, not clock or paths."""

from __future__ import annotations

import json
import math
from collections import Counter
from collections.abc import Sequence

from skewbound.conflicts import Conflict, Dropped
from skewbound.events import Event
from skewbound.order import Placed, Timeline
from skewbound.pipeline import Analysis
from skewbound.solve import Interval
from skewbound.timeutil import fmt_seconds, format_ts


def table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    cells = [[str(c) for c in row] for row in rows]
    widths = [
        max(len(h), *(len(r[i]) for r in cells)) if cells else len(h) for i, h in enumerate(headers)
    ]
    lines = ["  ".join(h.ljust(w) for h, w in zip(headers, widths, strict=True)).rstrip()]
    lines.append("  ".join("-" * w for w in widths))
    lines.extend(
        "  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip() for r in cells
    )
    return "\n".join(lines)


def dumps(payload: object) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"


def num(value: float | int) -> int | None:
    """JSON number for an exact µs value; unbounded sides become null."""
    return None if isinstance(value, float) and math.isinf(value) else int(value)


# --- host intervals -------------------------------------------------------------------------


def host_rows(analysis: Analysis) -> list[dict]:
    """One row per host: its interval, or the hull of its windows for a drifting host."""
    model, bounds = analysis.final_model, analysis.solution.bounds
    rows = []
    for host in sorted({v.host for v in model.variables}):
        mine = [(v, bounds[v]) for v in model.variables if v.host == host]
        lo = min(i.lo for _, i in mine)
        hi = max(i.hi for _, i in mine)
        n_anchors = sum(1 for a in model.anchors.values() if host in (a.before_host, a.after_host))
        if host == analysis.final_model.variables[model.reference].host:
            status = "reference"
        elif not Interval(lo, hi).bounded:
            status = "unanchored"
        else:
            status = "anchored"
        rows.append(
            {
                "host": host,
                "status": status,
                "windows": len(mine) if mine[0][0].window is not None else 1,
                "anchors": n_anchors,
                "lo_us": num(lo),
                "hi_us": num(hi),
                "width_us": num(hi - lo),
            }
        )
    return rows


def window_rows(analysis: Analysis) -> list[dict]:
    model, bounds = analysis.final_model, analysis.solution.bounds
    return [
        {
            "host": v.host,
            "window": v.window,
            "midpoint": format_ts(model.window_midpoint(v.window)),
            "lo_us": num(bounds[v].lo),
            "hi_us": num(bounds[v].hi),
        }
        for v in model.variables
        if v.window is not None
    ]


def intervals_text(analysis: Analysis, windows: bool = False) -> str:
    rows = [
        (
            r["host"],
            r["status"],
            r["windows"] if r["windows"] > 1 else "-",
            r["anchors"],
            fmt_seconds(r["lo_us"] if r["lo_us"] is not None else -math.inf),
            fmt_seconds(r["hi_us"] if r["hi_us"] is not None else math.inf),
            fmt_seconds(r["width_us"]) if r["width_us"] is not None else "unbounded",
        )
        for r in host_rows(analysis)
    ]
    out = "Offset intervals (seconds, logged = true + offset)\n" + table(
        ("host", "status", "windows", "anchors", "lo", "hi", "width"), rows
    )
    if windows:
        wrows = [
            (
                r["host"],
                r["window"],
                r["midpoint"],
                fmt_seconds(r["lo_us"]),
                fmt_seconds(r["hi_us"]),
            )
            for r in window_rows(analysis)
        ]
        out += "\n\nPer-window offsets (at the window midpoint)\n" + table(
            ("host", "window", "midpoint", "lo", "hi"), wrows
        )
    return out


# --- anchors and conflicts ------------------------------------------------------------------


def anchors_text(analysis: Analysis, limit: int | None = None) -> str:
    counts = Counter(a.rule for a in analysis.anchors)
    summary = table(("rule", "anchors"), sorted(counts.items()))
    shown = analysis.anchors if limit is None else analysis.anchors[:limit]
    rows = [
        (a.id, a.before_host, a.after_host, fmt_seconds(a.delta), fmt_seconds(a.bound_us))
        for a in shown
    ]
    return f"{len(analysis.anchors)} anchors\n{summary}\n\n" + table(
        ("anchor", "before", "after", "logged gap", "bound"), rows
    )


def conflict_payload(conflict: Conflict) -> dict:
    return {
        "weight_us": conflict.weight,
        "anchors": list(conflict.anchor_ids),
        "events": list(conflict.event_ids),
        "hosts": list(conflict.hosts),
    }


def conflicts_text(conflicts: Sequence[Conflict], dropped: Sequence[Dropped] = ()) -> str:
    if not conflicts:
        return "Conflicts: none (every anchor is consistent)"
    lines = [f"Conflicts: {len(conflicts)} negative cycle(s)"]
    for number, c in enumerate(conflicts, start=1):
        lines.append(
            f"  cycle {number}: {fmt_seconds(-c.weight)} s of contradiction over hosts "
            f"{', '.join(c.hosts)}"
        )
        lines.append(f"    anchors: {'; '.join(c.anchor_ids)}")
        lines.append(f"    events : {', '.join(c.event_ids)}")
    for d in dropped:
        lines.append(f"  dropped anchor {d.anchor_id} (outlier by {fmt_seconds(d.violation_us)} s)")
    return "\n".join(lines)


# --- timeline -------------------------------------------------------------------------------


def placed_text(p: Placed) -> str:
    if not p.anchored:
        return "unbounded"
    return f"{format_ts(int(p.lo))} .. {format_ts(int(p.hi))}"


def timeline_text(timeline: Timeline, host: str | None = None, limit: int | None = None) -> str:
    entries = [p for p in timeline.entries() if host in (None, p.event.host)]
    shown = entries if limit is None else entries[:limit]
    rows = [
        (n, p.event.id, p.event.kind, format_ts(p.event.ts), placed_text(p))
        for n, p in enumerate(shown, start=1)
    ]
    return table(("#", "event", "kind", "logged", "true time lies in"), rows)


def event_payload(p: Placed) -> dict:
    return {
        "id": p.event.id,
        "host": p.event.host,
        "kind": p.event.kind,
        "logged": format_ts(p.event.ts),
        "lo_us": num(p.lo),
        "hi_us": num(p.hi),
    }


def chain_text(chain: Sequence[Event], analysis: Analysis) -> str:
    """The chain in raw and corrected order; events involved in a raw inversion are marked."""
    from skewbound.order import Verdict, corrected_inversions, raw_inversions

    timeline = analysis.timeline
    step = {e.id: n for n, e in enumerate(chain, start=1)}
    bad = raw_inversions(chain)
    marked = {e.id for pair in bad for e in pair}
    raw = sorted(chain, key=lambda e: e.key)
    rows = [
        (n, step[e.id], e.id, e.kind, format_ts(e.ts), "<- inversion" if e.id in marked else "")
        for n, e in enumerate(raw, start=1)
    ]
    out = [
        "Attacker chain in raw timestamp order (step = true order)",
        table(("rank", "step", "event", "kind", "logged", "note"), rows),
        f"raw inversions: {len(bad)}",
    ]
    out.extend(
        f"  step {step[a.id]} ({a.id}) was logged after step {step[b.id]} ({b.id})" for a, b in bad
    )
    if timeline is None:
        out.append("corrected order: unavailable while the anchors contradict each other")
        return "\n".join(out)
    placed = sorted((timeline.placed(e.id) for e in chain), key=lambda p: p.sort_key)
    rows = [
        (n, step[p.event.id], p.event.id, p.event.host, placed_text(p))
        for n, p in enumerate(placed, start=1)
    ]
    pairs = [timeline.compare(chain[i].id, chain[i + 1].id).value for i in range(len(chain) - 1)]
    ok = all(v == Verdict.BEFORE.value for v in pairs)
    out += [
        "",
        "Attacker chain in corrected order",
        table(("rank", "step", "event", "host", "true time lies in"), rows),
        f"corrected inversions: {len(corrected_inversions(chain, timeline))}",
        "consecutive pairs: " + ", ".join(pairs) + (" (all before)" if ok else ""),
    ]
    return "\n".join(out)
