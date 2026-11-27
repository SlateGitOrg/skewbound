"""Acceptance tests on the seeded scenario (72 h, 6 hosts, ~3,000 events, ~150 anchors)."""

from skewbound.conflicts import find_conflicts
from skewbound.model import Variable, build_model
from skewbound.order import Verdict, corrected_inversions, raw_inversions
from skewbound.render import host_rows


def assert_truth_inside(analysis, truth):
    bounds = analysis.solution.bounds
    for host, offset in truth["offsets_us"].items():
        if host in truth["unanchored_hosts"]:
            continue
        assert bounds[Variable(host)].contains(offset), host
    for window, offset in truth["eng11"]["window_offsets_us"].items():
        assert bounds[Variable("eng11", int(window))].contains(offset), window


def test_intervals_contain_the_true_offsets_without_the_tampered_event(clean, truth):
    assert clean.solution.feasible and clean.conflicts == []
    assert_truth_inside(clean, truth)


def test_static_hosts_are_pinned_to_within_four_tenths_of_a_second(clean):
    for host in ("jump01", "eng07", "hist01"):
        assert clean.solution.bounds[Variable(host)].width <= 400_000, host


def test_the_reference_is_fixed_at_zero(clean):
    interval = clean.solution.bounds[Variable("dc01")]
    assert (interval.lo, interval.hi) == (0, 0)


def test_eng11_has_twelve_windows_each_containing_the_midpoint_offset(clean, truth):
    windows = [v for v in clean.final_model.variables if v.host == "eng11"]
    assert [v.window for v in windows] == list(range(12))
    for variable in windows:
        expected = truth["eng11"]["window_offsets_us"][str(variable.window)]
        assert clean.solution.bounds[variable].contains(expected), variable.name


def test_ws23_is_unanchored_and_never_ordered_against_other_hosts(clean):
    bounds = clean.solution.bounds[Variable("ws23")]
    assert not bounds.bounded
    rows = {r["host"]: r for r in host_rows(clean)}
    assert rows["ws23"]["status"] == "unanchored" and rows["ws23"]["lo_us"] is None
    timeline = clean.timeline
    ws = [e.id for e in clean.dataset.events if e.host == "ws23"]
    others = [e.id for e in clean.dataset.events if e.host != "ws23"][::5]
    for a in ws:
        for b in others:
            assert timeline.compare(a, b) is Verdict.UNDETERMINED


def test_with_zero_drift_allowance_the_conflicts_all_involve_eng11(clean_dataset, clean):
    config = clean_dataset.config.with_drift("eng11", 0)
    model = build_model(clean_dataset.events, clean.anchors, config)
    conflicts = find_conflicts(model)
    assert conflicts
    for conflict in conflicts:
        for anchor_id in conflict.anchor_ids:
            anchor = model.anchors[anchor_id]
            assert "eng11" in (anchor.before_host, anchor.after_host)


def test_attacker_chain_has_three_raw_inversions_and_none_after_correction(clean, truth):
    by_id = {e.id: e for e in clean.dataset.events}
    chain = [by_id[i] for i in truth["chain"]]
    assert len(raw_inversions(chain)) == 3
    assert corrected_inversions(chain, clean.timeline) == []
    for first, second in zip(chain, chain[1:], strict=False):
        assert clean.timeline.compare(first.id, second.id) is Verdict.BEFORE


def test_tampered_event_produces_a_negative_cycle_through_its_anchor(tampered, truth):
    assert not tampered.solution.feasible and tampered.timeline is None
    assert tampered.conflicts
    anchors = {a for c in tampered.conflicts for a in c.anchor_ids}
    assert truth["tampered_anchor"] in anchors
    assert truth["tampered_event"] in {e for c in tampered.conflicts for e in c.event_ids}
    assert all(c.weight < 0 for c in tampered.conflicts)


def test_drop_conflicts_removes_exactly_the_tampered_anchor(dropped, truth):
    assert [d.anchor_id for d in dropped.dropped] == [truth["tampered_anchor"]]
    assert dropped.dropped[0].violation_us > 590_000_000
    assert dropped.solution.feasible
    assert_truth_inside(dropped, truth)
    for host in ("jump01", "eng07", "hist01"):
        assert dropped.solution.bounds[Variable(host)].width <= 400_000


def test_bounds_equal_an_independent_floyd_warshall_solution(clean):
    from tests.fw import floyd_warshall_bounds

    model = clean.final_model
    constraints = [(e.src, e.dst, e.weight) for e in model.edges]
    expected = floyd_warshall_bounds(model.size, constraints, model.reference)
    got = [(clean.solution.bounds[v].lo, clean.solution.bounds[v].hi) for v in model.variables]
    assert got == expected
