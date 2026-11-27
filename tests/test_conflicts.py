from skewbound.anchors import Anchor
from skewbound.conflicts import find_conflicts, resolve_conflicts
from skewbound.model import Config, build_model
from tests.conftest import make_event


def anchor(aid, host_a, ts_a, host_b, ts_b, bound=100):
    return Anchor(aid, "r", aid + "-b", aid + "-a", host_a, host_b, ts_a, ts_b, bound)


def model_for(anchors):
    hosts = {a.before_host for a in anchors} | {a.after_host for a in anchors}
    events = [make_event(h + "-e", h, 0) for h in sorted(hosts)]
    return build_model(events, anchors, Config(reference="ref"))


# o_h1 in [900, 1000] by two agreeing anchors; a third one claims o_h1 in [0, 100].
AGREE_1 = anchor("a1", "ref", 0, "h1", 1000)
AGREE_2 = anchor("a2", "ref", 10, "h1", 1010)
OUTLIER = anchor("z9", "ref", 0, "h1", 100)


def test_conflict_names_events_and_anchors():
    (conflict,) = find_conflicts(model_for([AGREE_1, AGREE_2, OUTLIER]))
    assert "z9" in conflict.anchor_ids
    assert conflict.weight < 0
    assert "z9-a" in conflict.event_ids and "z9-b" in conflict.event_ids
    assert conflict.hosts == ("h1", "ref")


def test_no_conflict_for_consistent_evidence():
    assert find_conflicts(model_for([AGREE_1, AGREE_2])) == []


def test_drop_removes_the_outlier_not_the_majority():
    final, dropped = resolve_conflicts(model_for([AGREE_1, AGREE_2, OUTLIER]))
    assert [d.anchor_id for d in dropped] == ["z9"]
    assert set(final.anchors) == {"a1", "a2"}
    assert dropped[0].violation_us == 800  # nearest consistent value is 900, outlier allows <=100


def test_ties_go_to_the_larger_violation_then_the_smaller_id():
    # Two anchors disagree by the same amount: either removal restores feasibility, ids decide.
    low = anchor("m1", "ref", 0, "h1", 100)
    high = anchor("m2", "ref", 0, "h1", 1000)
    _, dropped = resolve_conflicts(model_for([low, high]))
    assert [d.anchor_id for d in dropped] == ["m1"]


def test_larger_violation_beats_smaller_id():
    # Two anchors agree; the third is far from both and must be the one dropped.
    near_a = anchor("b1", "ref", 0, "h1", 500)
    near_b = anchor("b2", "ref", 0, "h1", 520)
    far = anchor("zz", "ref", 0, "h1", 5000)
    _, dropped = resolve_conflicts(model_for([near_a, near_b, far]))
    assert [d.anchor_id for d in dropped] == ["zz"]


def test_independent_contradictions_are_resolved_one_by_one():
    h2_ok = anchor("c1", "ref", 0, "h2", 50)
    h2_ok2 = anchor("c2", "ref", 0, "h2", 55)
    h2_bad = anchor("c3", "ref", 0, "h2", 9000)
    anchors = [AGREE_1, AGREE_2, OUTLIER, h2_ok, h2_ok2, h2_bad]
    model = model_for(anchors)
    assert len(find_conflicts(model)) == 2
    _, dropped = resolve_conflicts(model)
    assert sorted(d.anchor_id for d in dropped) == ["c3", "z9"]
