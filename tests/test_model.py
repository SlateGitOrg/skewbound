from skewbound.anchors import Anchor
from skewbound.model import Config, Variable, build_model, parse_config
from skewbound.solve import solve
from tests.conftest import make_event


def anchor(aid, before_host, before_ts, after_host, after_ts, bound=200):
    return Anchor(
        aid, "r", aid + "b", aid + "a", before_host, after_host, before_ts, after_ts, bound
    )


def test_anchor_becomes_two_difference_constraints():
    events = [make_event("e1", "ref", 1000), make_event("e2", "h1", 1500)]
    model = build_model(events, [anchor("x", "ref", 1000, "h1", 1500)], Config(reference="ref"))
    ref, h1 = model.index[Variable("ref")], model.index[Variable("h1")]
    weights = {(e.src, e.dst): e.weight for e in model.edges}
    assert weights == {(ref, h1): 500, (h1, ref): 200 - 500}


def test_hand_computed_interval():
    # logged gap 500, at most 200 of latency: offset = 500 - latency lies in [300, 500]
    events = [make_event("e1", "ref", 1000), make_event("e2", "h1", 1500)]
    model = build_model(events, [anchor("x", "ref", 1000, "h1", 1500)], Config(reference="ref"))
    interval = solve(model).bounds[Variable("h1")]
    assert (interval.lo, interval.hi) == (300, 500)


def test_drifting_host_gets_windows_widening_and_links():
    hour = 3_600_000_000
    config = Config(reference="ref", window_us=hour, origin_us=0).with_drift("h1", 100)
    events = [
        make_event("r", "ref", 10),
        make_event("a", "h1", 10),
        make_event("b", "h1", hour + 10),
    ]
    anchors = [anchor("x", "ref", 10, "h1", 10 + 5), anchor("y", "ref", hour, "h1", hour + 10)]
    model = build_model(events, anchors, config)
    assert [v.name for v in model.variables] == ["h1@0", "h1@1", "ref"]
    rho_w = 360_000  # 100 ppm of one hour
    assert model.slack_us["h1"] == rho_w // 2
    ref, w0, w1 = (model.index[Variable(h, w)] for h, w in (("ref", None), ("h1", 0), ("h1", 1)))
    weights = {(e.src, e.dst, e.anchor): e.weight for e in model.edges}
    assert weights[(w0, w1, None)] == rho_w and weights[(w1, w0, None)] == rho_w
    assert weights[(ref, w0, "x")] == 5 + rho_w // 2  # delta + widening
    assert weights[(w0, ref, "x")] == 200 - 5 + rho_w // 2


def test_window_of_an_event_follows_its_logged_time():
    hour = 3_600_000_000
    config = Config(reference="ref", window_us=hour, origin_us=0).with_drift("h1", 50)
    events = [
        make_event("a", "h1", 5),
        make_event("b", "h1", 2 * hour + 5),
        make_event("r", "ref", 1),
    ]
    model = build_model(events, [], config)
    assert model.variable_for("h1", 2 * hour + 5) == Variable("h1", 2)
    assert model.variable_for("ref", 7) == Variable("ref")
    assert model.window_midpoint(1) == hour + hour // 2


def test_zero_drift_means_one_fixed_variable():
    config = Config(reference="ref").with_drift("h1", 0)
    model = build_model([make_event("a", "h1", 5), make_event("r", "ref", 1)], [], config)
    assert [v.name for v in model.variables] == ["h1", "ref"]


def test_config_parsing():
    config = parse_config(
        {
            "reference": "dc01",
            "window_hours": 6,
            "origin": "2026-03-02T00:00:00.000000Z",
            "hosts": {"eng11": {"drift_ppm_max": 50}},
        }
    )
    assert config.window_us == 6 * 3600 * 1_000_000
    assert config.drift_ppm["eng11"] == 50 and config.origin_us == 1_772_409_600_000_000
