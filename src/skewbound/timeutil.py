"""Exact integer-microsecond time handling. No floats touch a timestamp."""

from __future__ import annotations

import math
import re
from datetime import date
from fractions import Fraction

US = 1_000_000
HOUR_US = 3600 * US
DAY_US = 24 * HOUR_US

_TS = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{6})Z$")
_EPOCH_ORDINAL = date(1970, 1, 1).toordinal()


def parse_ts(text: str) -> int:
    """Parse UTC ISO-8601 with microseconds (``2026-03-02T08:00:00.123456Z``) to epoch µs."""
    match = _TS.match(text) if isinstance(text, str) else None
    if match is None:
        raise ValueError(f"not a UTC ISO-8601 timestamp with microseconds: {text!r}")
    year, month, day, hour, minute, second, micro = (int(g) for g in match.groups())
    if hour > 23 or minute > 59 or second > 59:
        raise ValueError(f"time of day out of range: {text!r}")
    days = date(year, month, day).toordinal() - _EPOCH_ORDINAL
    return (((days * 24 + hour) * 60 + minute) * 60 + second) * US + micro


def format_ts(us: int) -> str:
    days, rest = divmod(us, DAY_US)
    day = date.fromordinal(days + _EPOCH_ORDINAL)
    seconds, micro = divmod(rest, US)
    hour, seconds = divmod(seconds, 3600)
    minute, second = divmod(seconds, 60)
    return f"{day:%Y-%m-%d}T{hour:02d}:{minute:02d}:{second:02d}.{micro:06d}Z"


def seconds_to_us(value: float | int | str) -> int:
    """Convert a decimal number of seconds (as written in a config file) to exact µs."""
    return round(Fraction(str(value)) * US)


def ceil_us(value: Fraction) -> int:
    return math.ceil(value)


def fmt_seconds(us: float | int) -> str:
    """Render µs as seconds with six decimals; infinities as ``-inf`` / ``+inf``."""
    if isinstance(us, float):
        return "+inf" if us > 0 else "-inf"
    sign = "-" if us < 0 else ""
    mag = abs(us)
    return f"{sign}{mag // US}.{mag % US:06d}"
