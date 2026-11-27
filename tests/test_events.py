import json

import pytest

from skewbound.events import EventError, discover_logs, load_events, parse_event


def line(**over):
    base = {
        "id": "a-1",
        "host": "a",
        "ts": "2026-03-02T00:00:00.000001Z",
        "kind": "k",
        "fields": {},
    }
    base.update(over)
    return json.dumps(base)


def test_parse_event_converts_timestamp():
    event = parse_event(json.loads(line()))
    assert (event.id, event.host, event.kind) == ("a-1", "a", "k")
    assert event.ts % 1_000_000 == 1


@pytest.mark.parametrize(
    "obj, message",
    [
        ({"id": "x"}, "missing keys"),
        ({"id": "x", "host": "h", "ts": "t", "kind": "k", "fields": {}, "z": 1}, "unexpected keys"),
        ({"id": "", "host": "h", "ts": "t", "kind": "k", "fields": {}}, "non-empty string"),
        ({"id": "x", "host": "h", "ts": "t", "kind": "k", "fields": []}, "fields must be"),
        ({"id": "x", "host": "h", "ts": "nope", "kind": "k", "fields": {}}, "timestamp"),
    ],
)
def test_schema_violations_are_named(obj, message):
    with pytest.raises(EventError, match=message):
        parse_event(obj)


def test_loader_sorts_by_total_key(tmp_path):
    ts = "2026-03-02T00:00:00.000000Z"
    path = tmp_path / "x.jsonl"
    path.write_text(
        "\n".join(
            [
                line(id="b-2", host="b", ts=ts),
                line(id="a-2", host="a", ts=ts),
                line(id="a-1", host="a", ts=ts),
                line(id="z", host="a", ts="2026-03-01T23:59:59.999999Z"),
            ]
        )
    )
    assert [e.id for e in load_events([path])] == ["z", "a-1", "a-2", "b-2"]


def test_error_names_file_and_line(tmp_path):
    path = tmp_path / "h.jsonl"
    path.write_text(line() + "\n\n{not json}\n")
    with pytest.raises(EventError, match=r"h\.jsonl:3: invalid JSON"):
        load_events([path])


def test_duplicate_ids_across_files_are_rejected(tmp_path):
    (tmp_path / "a.jsonl").write_text(line() + "\n")
    (tmp_path / "b.jsonl").write_text(line() + "\n")
    with pytest.raises(EventError, match="duplicate event id 'a-1'"):
        load_events(discover_logs(tmp_path))
