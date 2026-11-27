import json

from skewbound.events import discover_logs, load_events
from skewbound.order import raw_inversions
from skewbound.synth import SEED, build_scenario, logged_time, true_offset_at_logged, write_scenario
from skewbound.timeutil import parse_ts


def test_scenario_is_deterministic_and_seed_sensitive():
    a, b = build_scenario(SEED), build_scenario(SEED)
    assert a.events == b.events and a.truth == b.truth
    assert build_scenario(SEED + 1).events != a.events


def test_scenario_size_matches_the_documented_shape(dataset, clean):
    assert 2_900 <= len(dataset.events) <= 3_200
    assert 140 <= len(clean.anchors) <= 160
    assert {e.host for e in dataset.events} == {
        "dc01",
        "jump01",
        "eng07",
        "hist01",
        "eng11",
        "ws23",
    }


def test_logged_time_follows_the_documented_offsets():
    start = parse_ts("2026-03-02T00:00:00.000000Z")
    assert logged_time("jump01", start) - start == -97_250_000
    assert logged_time("eng07", start) - start == 312_004_000
    assert logged_time("hist01", start) - start == 3_600_000_000
    assert logged_time("eng11", start) - start == 4_500_000
    assert (
        logged_time("eng11", start + 72 * 3600 * 1_000_000) - start - 72 * 3600 * 1_000_000
        == 4_500_000 + 10_368_000
    )


def test_true_offset_inverts_the_logging_function():
    start = parse_ts("2026-03-02T00:00:00.000000Z")
    true = start + 40 * 3600 * 1_000_000
    logged = logged_time("eng11", true)
    assert abs(true_offset_at_logged("eng11", logged) - (logged - true)) < 1


def test_truth_lists_offsets_chain_and_tampered_event(truth, dataset):
    ids = {e.id for e in dataset.events}
    assert truth["offsets_us"]["hist01"] == 3_600_000_000
    assert len(truth["chain"]) == 8 and set(truth["chain"]) <= ids
    assert truth["tampered_event"] in ids
    assert len(truth["eng11"]["window_offsets_us"]) == 12


def test_chain_has_three_raw_inversions(dataset, truth):
    by_id = {e.id: e for e in dataset.events}
    chain = [by_id[i] for i in truth["chain"]]
    assert [e.host for e in chain] == [
        "jump01",
        "jump01",
        "jump01",
        "eng07",
        "hist01",
        "eng11",
        "dc01",
        "dc01",
    ]
    assert len(raw_inversions(chain)) == 3


def test_tampered_event_was_moved_back_600_seconds(dataset, truth):
    by_id = {e.id: e for e in dataset.events}
    connect = by_id[truth["tampered_event"]]
    accept = by_id[truth["tampered_accept_event"]]
    # accept is on hist01 (+3600 s); the connect on eng07 (+312 s, minus the 600 s edit)
    gap = accept.ts - connect.ts
    assert 3_887_996_000 <= gap <= 3_887_996_000 + 150_000


def test_written_files_load_back_and_shuffling_does_not_change_the_events(tmp_path):
    scenario = build_scenario()
    write_scenario(scenario, tmp_path / "a")
    write_scenario(scenario, tmp_path / "b", shuffle_seed=7)
    first = load_events(discover_logs(tmp_path / "a" / "logs"))
    second = load_events(discover_logs(tmp_path / "b" / "logs"))
    assert first == second
    lines_a = (tmp_path / "a" / "logs" / "eng07.jsonl").read_text().splitlines()
    lines_b = (tmp_path / "b" / "logs" / "eng07.jsonl").read_text().splitlines()
    assert lines_a != lines_b and sorted(lines_a) == sorted(lines_b)
    assert json.loads((tmp_path / "a" / "truth.json").read_text()) == scenario.truth


def test_write_scenario_clears_stale_host_logs(tmp_path):
    scenario = build_scenario(SEED)
    write_scenario(scenario, tmp_path)
    stale = tmp_path / "logs" / "old01.jsonl"
    stale.write_text("{}\n", encoding="utf-8")
    write_scenario(scenario, tmp_path)
    assert not stale.exists()
    assert len(list((tmp_path / "logs").glob("*.jsonl"))) == 6
