from hypothesis import given, settings
from hypothesis import strategies as st

from skewbound.model import Edge
from skewbound.solve import bounds_from_edges
from tests.fw import floyd_warshall_bounds

SETTINGS = settings(max_examples=200, deadline=None, database=None)


@st.composite
def consistent_systems(draw):
    size = draw(st.integers(2, 8))
    raw = draw(st.lists(st.integers(-2000, 2000), min_size=size, max_size=size))
    offsets = [x - raw[0] for x in raw]  # variable 0 is the reference, fixed at 0
    pairs = st.tuples(st.integers(0, size - 1), st.integers(0, size - 1), st.integers(0, 60))
    anchors = draw(st.lists(pairs.filter(lambda p: p[0] != p[1]), min_size=0, max_size=16))
    return size, offsets, anchors


def edges_for(offsets, anchors):
    """Each anchor says: 0 <= true gap <= slack, so both directions are consistent with offsets."""
    edges = []
    for i, j, slack in anchors:
        gap = offsets[j] - offsets[i]
        edges.append(Edge(i, j, gap + slack, f"{i}-{j}"))
        edges.append(Edge(j, i, -gap, f"{i}-{j}"))
    return edges


@SETTINGS
@given(consistent_systems())
def test_bellman_ford_equals_floyd_warshall_and_contains_truth(system):
    size, offsets, anchors = system
    edges = edges_for(offsets, anchors)
    got = bounds_from_edges(size, edges, 0)
    expected = floyd_warshall_bounds(size, [(e.src, e.dst, e.weight) for e in edges], 0)
    assert [(i.lo, i.hi) for i in got] == expected
    for value, interval in zip(offsets, got, strict=True):
        assert interval.lo <= value <= interval.hi


@SETTINGS
@given(consistent_systems(), st.tuples(st.integers(0, 7), st.integers(0, 7), st.integers(0, 60)))
def test_adding_a_consistent_anchor_never_widens_an_interval(system, extra):
    size, offsets, anchors = system
    i, j, slack = extra[0] % size, extra[1] % size, extra[2]
    before = bounds_from_edges(size, edges_for(offsets, anchors), 0)
    after = bounds_from_edges(size, edges_for(offsets, [*anchors, (i, j, slack)]), 0)
    for old, new in zip(before, after, strict=True):
        assert new.lo >= old.lo and new.hi <= old.hi
