import pytest
import yaml

from skewbound.anchors import (
    BUILTIN_RULES,
    RuleError,
    extract_anchors,
    match_anchors,
    parse_rules,
)
from tests.conftest import make_event

NET = ("src_ip", "src_port", "dst_ip", "dst_port", "proto")


def net(kind, event_id, host, ts, port=40000):
    fields = dict(zip(NET, ("10.0.0.1", port, "10.0.0.2", 389, "tcp"), strict=True))
    return make_event(event_id, host, ts, kind, **fields)


def rules(*kinds):
    return [BUILTIN_RULES[k] for k in kinds]


def test_builtin_bounds_match_the_physical_limits():
    assert BUILTIN_RULES["net_connect"].bound_us == 200_000
    assert BUILTIN_RULES["smb_write"].bound_us == 1_000_000
    assert BUILTIN_RULES["kerberos_tgs"].bound_us == 5_000_000


def test_network_anchor_keeps_both_event_ids_and_the_bound():
    events = [net("net_connect", "c1", "jump01", 1000), net("net_accept", "a1", "dc01", 5000)]
    (anchor,) = extract_anchors(events, rules("net_connect"))
    assert (anchor.before_event, anchor.after_event) == ("c1", "a1")
    assert (anchor.before_host, anchor.after_host) == ("jump01", "dc01")
    assert anchor.bound_us == 200_000 and anchor.delta == 4000
    assert anchor.id == "net_connect:c1>a1"


def test_repeated_tuple_is_matched_in_order_of_occurrence():
    events = [
        net("net_connect", "c1", "h1", 100),
        net("net_connect", "c2", "h1", 900),
        net("net_accept", "a1", "dc01", 150),
        net("net_accept", "a2", "dc01", 950),
    ]
    pairs = {(a.before_event, a.after_event) for a in extract_anchors(events, rules("net_connect"))}
    assert pairs == {("c1", "a1"), ("c2", "a2")}


def test_different_ports_do_not_match():
    events = [net("net_connect", "c1", "h1", 100, port=1), net("net_accept", "a1", "dc01", 150, 2)]
    assert extract_anchors(events, rules("net_connect")) == []


def test_same_host_pairs_carry_no_information():
    events = [net("net_connect", "c1", "h1", 100), net("net_accept", "a1", "h1", 150)]
    assert extract_anchors(events, rules("net_connect")) == []


def test_smb_anchor_matches_path_and_hash():
    write = make_event("w", "jump01", 10, "smb_write", path="\\\\eng07\\a.bin", sha256="aa")
    good = make_event("f", "eng07", 20, "file_create", path="\\\\eng07\\a.bin", sha256="aa")
    wrong_hash = make_event("g", "eng07", 20, "file_create", path="\\\\eng07\\a.bin", sha256="bb")
    anchors = extract_anchors([write, good, wrong_hash], rules("smb_write"))
    assert [a.id for a in anchors] == ["smb_write:w>f"]


def test_kerberos_anchor_matches_ticket_id_and_skips_events_without_it():
    tgs = make_event("t", "dc01", 10, "kerberos_tgs", ticket_id="T1")
    logon = make_event("l", "eng11", 20, "logon", ticket_id="T1")
    other = make_event("o", "eng11", 20, "logon")  # a plain logon without a ticket
    anchors = extract_anchors([tgs, logon, other], rules("kerberos_tgs"))
    assert [(a.before_event, a.after_event) for a in anchors] == [("t", "l")]


def test_parse_rules_builtin_override_and_custom():
    parsed = parse_rules(
        yaml.safe_load(
            """
anchors:
  - kind: net_connect
    bound_s: 0.05
  - name: dns
    from_kind: dns_query
    to_kind: dns_answer
    match: [txid]
    bound_s: 2
"""
        )
    )
    assert parsed[0].bound_us == 50_000 and parsed[0].to_kind == "net_accept"
    assert (parsed[1].name, parsed[1].match, parsed[1].bound_us) == ("dns", ("txid",), 2_000_000)


@pytest.mark.parametrize(
    "doc",
    [
        {"anchors": []},
        {"anchors": [{"kind": "nope"}]},
        {"anchors": [{"kind": "net_connect", "bound_s": -1}]},
        {"anchors": [{"kind": "net_connect"}, {"kind": "net_connect"}]},
        {"anchors": [{"name": "x"}]},
        {"rules": []},
    ],
)
def test_bad_rule_files_are_rejected(doc):
    with pytest.raises(RuleError):
        parse_rules(doc)


def test_unequal_counts_for_a_repeated_key_are_reported():
    events = [
        net("net_connect", "c1", "h1", 100),
        net("net_connect", "c2", "h1", 900),
        net("net_accept", "a2", "dc01", 950),
    ]
    anchors, warnings = match_anchors(events, rules("net_connect"))
    assert len(anchors) == 1
    (warning,) = warnings
    assert "net_connect" in warning and "2 net_connect" in warning and "1 net_accept" in warning


def test_equal_counts_produce_no_warning():
    events = [net("net_connect", "c1", "h1", 100), net("net_accept", "a1", "dc01", 150)]
    assert match_anchors(events, rules("net_connect"))[1] == []
