import pytest

from skewbound.timeutil import fmt_seconds, format_ts, parse_ts, seconds_to_us


def test_parse_known_instant():
    assert parse_ts("1970-01-01T00:00:01.500000Z") == 1_500_000
    assert parse_ts("2026-03-02T00:00:00.000000Z") == 1_772_409_600_000_000


def test_round_trip_keeps_microseconds():
    text = "2026-11-05T23:59:59.000007Z"
    assert format_ts(parse_ts(text)) == text


@pytest.mark.parametrize(
    "bad",
    [
        "2026-03-02T00:00:00Z",
        "2026-03-02 00:00:00.000000Z",
        "2026-03-02T00:00:00.000000+01:00",
        "2026-13-02T00:00:00.000000Z",
        "2026-03-02T24:00:00.000000Z",
        12,
    ],
)
def test_parse_rejects_non_utc_microsecond_timestamps(bad):
    with pytest.raises(ValueError):
        parse_ts(bad)


def test_seconds_are_exact_decimals():
    assert seconds_to_us("0.2") == 200_000
    assert seconds_to_us(1) == 1_000_000
    assert seconds_to_us(0.1) == 100_000


def test_fmt_seconds_signs_and_infinities():
    assert fmt_seconds(-97_250_000) == "-97.250000"
    assert fmt_seconds(5) == "0.000005"
    assert fmt_seconds(float("inf")) == "+inf"
    assert fmt_seconds(float("-inf")) == "-inf"
