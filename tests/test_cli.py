import json
import re

import pytest

from skewbound.cli import main

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr().out
    return code, " ".join(ANSI.sub("", out).split()), out


def data(scenario_dir):
    return ["--data", str(scenario_dir)]


def test_anchors_lists_counts_per_rule(capsys, scenario_dir):
    code, text, _ = run(capsys, "anchors", *data(scenario_dir), "--limit", "3")
    assert code == 0
    assert re.search(r"153 anchors", text) and "net_connect" in text and "kerberos_tgs" in text


def test_solve_without_dropping_reports_the_contradiction(capsys, scenario_dir, truth):
    code, text, _ = run(capsys, "solve", *data(scenario_dir))
    assert code == 2
    assert truth["tampered_event"] in text and "--drop-conflicts" in text


def test_solve_with_drop_conflicts_names_the_dropped_anchor(capsys, scenario_dir, truth):
    code, text, _ = run(capsys, "solve", *data(scenario_dir), "--drop-conflicts", "--windows")
    assert code == 0
    assert f"dropped anchor {truth['tampered_anchor']}" in text
    assert "ws23 unanchored" in text and "Per-window offsets" in text


def test_solve_json_has_exact_microsecond_bounds(capsys, scenario_dir):
    code, _, raw = run(capsys, "solve", *data(scenario_dir), "--drop-conflicts", "--json")
    payload = json.loads(raw)
    hosts = {h["host"]: h for h in payload["hosts"]}
    assert code == 0 and payload["feasible"] and len(payload["windows"]) == 12
    assert hosts["ws23"]["lo_us"] is None and hosts["ws23"]["hi_us"] is None
    assert hosts["hist01"]["lo_us"] <= 3_600_000_000 <= hosts["hist01"]["hi_us"]


def test_timeline_filters_by_host(capsys, scenario_dir):
    code, text, _ = run(
        capsys,
        "timeline",
        *data(scenario_dir),
        "--drop-conflicts",
        "--host",
        "dc01",
        "--limit",
        "2",
    )
    assert code == 0 and text.count("dc01-") == 2 and "jump01-" not in text


def test_order_reports_the_three_valued_verdict(capsys, scenario_dir, truth):
    chain = truth["chain"]
    code, text, _ = run(
        capsys, "order", *data(scenario_dir), "--drop-conflicts", chain[4], chain[5]
    )
    assert code == 0 and "(before)" in text
    code, text, _ = run(
        capsys, "order", *data(scenario_dir), "--drop-conflicts", chain[5], chain[4]
    )
    assert "(after)" in text


def test_order_with_an_unknown_event_fails_cleanly(capsys, scenario_dir):
    code = main(["order", *data(scenario_dir), "--drop-conflicts", "nope-1", "nope-2"])
    assert code == 1
    assert "unknown event id: nope-1" in capsys.readouterr().err


def test_missing_logs_is_a_clean_error(capsys, tmp_path):
    assert main(["solve", "--data", str(tmp_path)]) == 1
    assert "no *.jsonl logs" in capsys.readouterr().err


def test_demo_text_lists_all_six_hosts_and_the_planted_evidence(capsys, tmp_path, truth):
    code, text, _ = run(capsys, "demo", "--out", str(tmp_path / "demo"))
    assert code == 0
    for host in ("dc01", "jump01", "eng07", "hist01", "eng11", "ws23"):
        assert re.search(rf"\b{host} (reference|anchored|unanchored)\b", text), host
    assert truth["tampered_event"] in text and "raw inversions: 3" in text
    assert "corrected inversions: 0" in text and text.count("<- inversion") == 4


def test_demo_json_is_byte_identical_across_runs_and_shuffled_input(capsys, tmp_path):
    outputs = []
    for name, extra in (("a", []), ("b", []), ("c", ["--shuffle", "99"])):
        _, _, raw = run(capsys, "demo", "--json", "--out", str(tmp_path / name), *extra)
        outputs.append(raw)
    assert outputs[0] == outputs[1] == outputs[2]
    payload = json.loads(outputs[0])
    assert payload["chain"]["corrected_inversions"] == []
    assert len(payload["chain"]["raw_inversions"]) == 3
    assert set(payload["unanchored_compare"].values()) == {"undetermined"}


@pytest.mark.parametrize("command", ["solve", "timeline"])
def test_json_flag_emits_parseable_output(capsys, scenario_dir, command):
    _, _, raw = run(capsys, command, *data(scenario_dir), "--drop-conflicts", "--json")
    json.loads(raw)


def test_malformed_yaml_is_a_clean_error(capsys, scenario_dir, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("rules: [unclosed\n", encoding="utf-8")
    for flag in ("--rules", "--config"):
        code = main(["solve", *data(scenario_dir), flag, str(bad)])
        err = capsys.readouterr().err
        assert code == 1 and err.startswith("skewbound: error:")


def test_unequal_anchor_counts_warn_on_stderr(capsys, tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    rec = {"host": "h1", "kind": "net_connect", "fields": {"k": 1}}
    acc = {"host": "dc01", "kind": "net_accept", "fields": {"k": 1}}
    rows = {
        "h1": [
            {**rec, "id": "c1", "ts": "2026-01-01T00:00:00.000000Z"},
            {**rec, "id": "c2", "ts": "2026-01-01T00:01:00.000000Z"},
        ],
        "dc01": [{**acc, "id": "a1", "ts": "2026-01-01T00:00:00.100000Z"}],
    }
    for host, events in rows.items():
        text = "\n".join(json.dumps(e) for e in events) + "\n"
        (logs / f"{host}.jsonl").write_text(text, encoding="utf-8")
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "anchors:\n  - name: pair\n    from_kind: net_connect\n    to_kind: net_accept\n"
        "    match: [k]\n    bound_s: 0.2\n",
        encoding="utf-8",
    )
    code = main(["anchors", "--logs", str(logs), "--rules", str(rules)])
    captured = capsys.readouterr()
    assert code == 0
    assert "skewbound: warning: rule pair" in captured.err
    assert "2 net_connect but 1 net_accept" in captured.err
    assert "warning" not in captured.out
