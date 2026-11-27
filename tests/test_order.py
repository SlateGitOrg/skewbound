import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from skewbound.anchors import Anchor
from skewbound.model import Config, build_model
from skewbound.order import Timeline, Verdict, raw_inversions
from skewbound.solve import solve
from tests.conftest import make_event


def small_timeline():
    # ref and h1: logged gap 500 with at most 200 of latency -> offset of h1 in [300, 500]
    events = [
        make_event("r1", "ref", 1_000),
        make_event("r2", "ref", 9_000),
        make_event("h1", "h1", 1_700),  # true time in [1200, 1400]
        make_event("h2", "h1", 9_500),  # true time in [9000, 9200]
        make_event("h3", "h1", 1_650),  # true time in [1150, 1350]
        make_event("lone", "lone", 50),  # no anchors: unbounded
    ]
    anchors = [Anchor("x", "r", "r1", "h1", "ref", "h1", 1_000, 1_500, 200)]
    model = build_model(events, anchors, Config(reference="ref"))
    return Timeline(events, model, solve(model))


def test_intervals_are_logged_time_minus_offset_bounds():
    placed = small_timeline().placed("h1")
    assert (placed.lo, placed.hi) == (1_700 - 500, 1_700 - 300)


def test_before_after_and_undetermined():
    t = small_timeline()
    assert t.compare("r1", "h1") is Verdict.BEFORE  # 1000 < [1200, 1400]
    assert t.compare("h1", "r1") is Verdict.AFTER
    assert t.compare("h3", "h1") is Verdict.BEFORE  # same fixed offset: logged times decide
    assert t.compare("r2", "h2") is Verdict.UNDETERMINED  # 9000 touches [9000, 9200]: overlap


def test_overlapping_intervals_are_never_ordered():
    events = [make_event("a", "ref", 1_000), make_event("b", "h1", 1_000)]
    anchors = [Anchor("x", "r", "a", "b", "ref", "h1", 1_000, 1_000, 200)]
    model = build_model(events, anchors, Config(reference="ref"))
    t = Timeline(events, model, solve(model))
    assert t.compare("a", "b") is Verdict.UNDETERMINED


def test_unanchored_host_is_undetermined_against_everyone():
    t = small_timeline()
    for other in ("r1", "r2", "h1", "h2"):
        assert t.compare("lone", other) is Verdict.UNDETERMINED
        assert t.compare(other, "lone") is Verdict.UNDETERMINED


def test_unanchored_events_sort_last():
    ids = [p.event.id for p in small_timeline().entries()]
    assert ids[-1] == "lone"


def test_infeasible_solution_has_no_timeline():
    events = [make_event("a", "ref", 0), make_event("b", "h1", 0)]
    anchors = [
        Anchor("x", "r", "a", "b", "ref", "h1", 0, 1_000, 10),
        Anchor("y", "r", "a", "b", "ref", "h1", 0, 5_000, 10),
    ]
    model = build_model(events, anchors, Config(reference="ref"))
    with pytest.raises(ValueError):
        Timeline(events, model, solve(model))


def test_raw_inversions_counts_pairs_in_true_order():
    chain = [make_event("1", "a", 30), make_event("2", "a", 10), make_event("3", "a", 20)]
    assert [(x.id, y.id) for x, y in raw_inversions(chain)] == [("1", "2"), ("1", "3")]


@settings(max_examples=200, deadline=None, database=None)
@given(st.data())
def test_compare_is_antisymmetric_and_undetermined_symmetric(dropped, data):
    timeline = dropped.timeline
    ids = [e.id for e in dropped.dataset.events]
    a, b = data.draw(st.sampled_from(ids)), data.draw(st.sampled_from(ids))
    forward, backward = timeline.compare(a, b), timeline.compare(b, a)
    assert forward is backward.flipped()
    assert (forward is Verdict.UNDETERMINED) == (backward is Verdict.UNDETERMINED)


def test_compare_is_antisymmetric_inside_drifting_windows():
    events = [make_event(f"e{i}", "dr", t) for i, t in enumerate((0, 400_000, 2_500_000))]
    events += [make_event("r", "ref", 0), make_event("far", "dr", 7_000_000_000)]
    anchors = [Anchor("x", "r", "r", "e0", "ref", "dr", 0, 1_000, 10)]
    cfg = Config(reference="ref", origin_us=0).with_drift("dr", 50)
    model = build_model(events, anchors, cfg)
    timeline = Timeline(events, model, solve(model))
    for a in events:
        for b in events:
            f, r = timeline.compare(a.id, b.id), timeline.compare(b.id, a.id)
            assert f is r.flipped()
    assert timeline.compare("e0", "e1") is Verdict.UNDETERMINED
