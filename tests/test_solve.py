from skewbound.model import Edge
from skewbound.solve import INF, bounds_from_edges, find_negative_cycle


def test_unconnected_variable_is_unbounded_not_zero():
    edges = [Edge(0, 1, 5, "a"), Edge(1, 0, -3, "a")]
    intervals = bounds_from_edges(3, edges, 0)
    assert (intervals[1].lo, intervals[1].hi) == (3, 5)
    assert (intervals[2].lo, intervals[2].hi) == (-INF, INF)
    assert not intervals[2].bounded


def test_shortest_paths_combine_indirect_evidence():
    # 0 -> 1 -> 2 gives o2 <= 3 + 4 even though no direct anchor touches the reference
    edges = [
        Edge(0, 1, 3, "a"),
        Edge(1, 0, 0, "a"),
        Edge(1, 2, 4, "b"),
        Edge(2, 1, 0, "b"),
    ]
    interval = bounds_from_edges(3, edges, 0)[2]
    assert (interval.lo, interval.hi) == (0, 7)


def test_negative_cycle_is_returned_in_edge_order():
    edges = [Edge(0, 1, 2, "a"), Edge(1, 2, 2, "b"), Edge(2, 0, -5, "c"), Edge(0, 3, 1, "d")]
    cycle = find_negative_cycle(4, edges)
    assert cycle is not None
    assert sorted(e.anchor for e in cycle) == ["a", "b", "c"]
    assert sum(e.weight for e in cycle) == -1
    for first, second in zip(cycle, cycle[1:] + cycle[:1], strict=True):
        assert first.dst == second.src


def test_zero_weight_cycle_is_feasible():
    assert find_negative_cycle(2, [Edge(0, 1, 4, "a"), Edge(1, 0, -4, "a")]) is None


def test_empty_system_has_no_cycle():
    assert find_negative_cycle(0, []) is None
