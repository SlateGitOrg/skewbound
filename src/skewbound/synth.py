"""Seeded multi-host intrusion scenario with known clock errors and planted evidence.

Hosts and true offsets (``logged = true + offset``):

* ``dc01``   0, the reference
* ``jump01`` -97.250 s
* ``eng07``  +312.004 s
* ``hist01`` +3600 s (local CET written as UTC)
* ``eng11``  +4.5 s, drifting at +40 ppm (+10.368 s over 72 h)
* ``ws23``   -33.5 s, but it produces no anchor-producing traffic

Planted: an 8-event attacker chain ``jump01 -> eng07 -> hist01 -> eng11 -> dc01`` whose raw
timestamp order has exactly three inversions, and one ``eng07`` event moved back 600 s
(anti-forensic edit) that takes part in one ``net_connect`` anchor to ``hist01``.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

from skewbound.timeutil import DAY_US, US, format_ts, parse_ts

SEED = 1414
START_US = parse_ts("2026-03-02T00:00:00.000000Z")
SPAN_US = 3 * DAY_US
MARGIN_US = 10 * 60 * US
WINDOW_US = 6 * 3600 * US

IPS = {
    "dc01": "10.20.0.10",
    "jump01": "10.20.1.5",
    "eng07": "10.20.2.7",
    "hist01": "10.20.3.20",
    "eng11": "10.20.2.11",
    "ws23": "10.20.4.23",
}
HOSTS = tuple(sorted(IPS))
FIXED_OFFSET_US = {
    "dc01": 0,
    "jump01": -97_250_000,
    "eng07": 312_004_000,
    "hist01": 3_600_000_000,
    "ws23": -33_500_000,
}
ENG11_BASE_US = 4_500_000
ENG11_DRIFT_PPM = 40
TAMPER_SHIFT_US = 600 * US

CHAIN_STEPS = (  # (seconds after the chain start, host, kind)
    (0, "jump01", "remote_logon"),
    (60, "jump01", "credential_access"),
    (120, "jump01", "smb_session_open"),
    (200, "eng07", "service_install"),
    (600, "hist01", "remote_logon"),
    (900, "eng11", "remote_logon"),
    (1000, "dc01", "directory_replication"),
    (1100, "dc01", "ticket_request_anomaly"),
)
CHAIN_START_US = START_US + 30 * 3600 * US

NOISE_PER_HOST = 450
NOISE_KINDS = ("process_create", "auth_success", "dns_query", "service_start", "registry_set")
STATIC_ANCHOR_HOSTS = ("jump01", "eng07", "hist01")
EDGE_HOSTS = (*STATIC_ANCHOR_HOSTS, "eng11")


def logged_time(host: str, true_us: int) -> int:
    """The timestamp ``host`` writes for true time ``true_us`` (integer arithmetic only)."""
    if host == "eng11":
        return true_us + ENG11_BASE_US + (true_us - START_US) * ENG11_DRIFT_PPM // US
    return true_us + FIXED_OFFSET_US[host]


def true_offset_at_logged(host: str, logged_us: int) -> Fraction:
    """The host's true offset at the moment it logged ``logged_us``."""
    if host != "eng11":
        return Fraction(FIXED_OFFSET_US[host])
    rate = Fraction(ENG11_DRIFT_PPM, US)
    true_elapsed = (Fraction(logged_us - START_US) - ENG11_BASE_US) / (1 + rate)
    return ENG11_BASE_US + rate * true_elapsed


@dataclass
class Scenario:
    events: list[dict]
    truth: dict
    rules_yaml: str
    hosts_yaml: str


class _Builder:
    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.raw: list[tuple[int, str, int, str, dict, str | None, int]] = []
        self._port = 49_152
        self._ticket = 0

    def add(self, host, true_us, kind, fields, label=None, shift_us=0) -> None:
        self.raw.append((true_us, host, len(self.raw), kind, fields, label, shift_us))

    def port(self) -> int:
        self._port += 1
        return self._port

    def latency(self) -> int:
        return self.rng.randrange(500, 150_001)  # 0.5 ms .. 150 ms

    def when(self, lo_us: int = MARGIN_US, hi_us: int = SPAN_US - MARGIN_US) -> int:
        return START_US + self.rng.randrange(lo_us, hi_us)

    def net(self, src, dst, t, dst_port, tuple_=None, labels=None, shift_us=0) -> tuple:
        tup = tuple_ or (IPS[src], self.port(), IPS[dst], dst_port, "tcp")
        fields = dict(zip(("src_ip", "src_port", "dst_ip", "dst_port", "proto"), tup, strict=True))
        lat = self.latency()
        self.add(src, t, "net_connect", dict(fields), labels[0] if labels else None, shift_us)
        self.add(dst, t + lat, "net_accept", dict(fields), labels[1] if labels else None)
        return tup


def build_scenario(seed: int = SEED) -> Scenario:
    b = _Builder(seed)
    rng = b.rng

    # Noise: background events on every host (no anchor kinds).
    for host in HOSTS:
        for _ in range(NOISE_PER_HOST):
            kind = rng.choice(NOISE_KINDS)
            b.add(
                host, b.when(), kind, {"pid": rng.randrange(100, 65_000), "n": rng.randrange(1000)}
            )
    # ws23 talks to the outside world only: connects nobody on the network ever accepts.
    for _ in range(20):
        b.add(
            "ws23",
            b.when(),
            "net_connect",
            {
                "src_ip": IPS["ws23"],
                "src_port": b.port(),
                "dst_ip": f"203.0.113.{rng.randrange(1, 255)}",
                "dst_port": 443,
                "proto": "tcp",
            },
        )

    # Network anchors with the domain controller, in both directions.
    for host in STATIC_ANCHOR_HOSTS:
        first: tuple | None = None
        for i in range(12):
            reuse = first if i in (4, 8) else None  # a repeated 5-tuple, matched in order
            tup = b.net(host, "dc01", b.when(), rng.choice((88, 389, 3268)), tuple_=reuse)
            first = first or tup
        for _ in range(12):
            b.net("dc01", host, b.when(), rng.choice((445, 5985)))
    for window in range(SPAN_US // WINDOW_US):  # eng11: four anchors in every 6 h window
        lo = window * WINDOW_US + MARGIN_US
        hi = (window + 1) * WINDOW_US - MARGIN_US
        for _ in range(2):
            b.net("eng11", "dc01", b.when(lo, hi), rng.choice((88, 389)))
            b.net("dc01", "eng11", b.when(lo, hi), rng.choice((445, 5985)))

    # Kerberos: a ticket granted by the DC, used to log on at the target.
    for host in EDGE_HOSTS:
        for _ in range(5):
            b._ticket += 1
            ticket = f"TGS-{b._ticket:05d}"
            t = b.when()
            b.add("dc01", t, "kerberos_tgs", {"ticket_id": ticket, "service": f"cifs/{host}"})
            b.add(host, t + b.latency(), "logon", {"ticket_id": ticket, "logon_type": 3})

    # SMB writes along the pivot path (never touching eng11).
    for src, dst in (("jump01", "eng07"), ("eng07", "hist01")):
        for i in range(6):
            t = b.when()
            digest = hashlib.sha256(f"{seed}:{src}:{dst}:{i}".encode()).hexdigest()
            path = f"\\\\{dst}\\admin$\\update{i}.bin"
            b.add(src, t, "smb_write", {"path": path, "sha256": digest})
            b.add(dst, t + b.latency(), "file_create", {"path": path, "sha256": digest})

    # Planted: the attacker chain.
    for step, (offset_s, host, kind) in enumerate(CHAIN_STEPS):
        b.add(host, CHAIN_START_US + offset_s * US, kind, {"step": step}, label=f"chain-{step}")

    # Planted: an eng07 -> hist01 connection whose eng07 log time was moved back 600 s.
    b.net(
        "eng07",
        "hist01",
        START_US + 41 * 3600 * US + 17 * US,
        445,
        labels=("tamper-connect", "tamper-accept"),
        shift_us=-TAMPER_SHIFT_US,
    )

    # Final ids: per host, in true-time order.
    b.raw.sort(key=lambda r: (r[0], r[1], r[2]))
    counters = dict.fromkeys(HOSTS, 0)
    labels: dict[str, str] = {}
    events = []
    for true_us, host, _, kind, fields, label, shift in b.raw:
        counters[host] += 1
        event_id = f"{host}-{counters[host]:05d}"
        if label:
            labels[label] = event_id
        events.append(
            {
                "id": event_id,
                "host": host,
                "ts": format_ts(logged_time(host, true_us) + shift),
                "kind": kind,
                "fields": fields,
            }
        )

    windows = {}
    for w in range(SPAN_US // WINDOW_US):
        mid = START_US + w * WINDOW_US + WINDOW_US // 2
        windows[str(w)] = round(true_offset_at_logged("eng11", mid))
    truth = {
        "seed": seed,
        "reference": "dc01",
        "offsets_us": dict(sorted(FIXED_OFFSET_US.items())),
        "eng11": {
            "base_offset_us": ENG11_BASE_US,
            "drift_ppm": ENG11_DRIFT_PPM,
            "start": format_ts(START_US),
            "window_offsets_us": windows,
        },
        "unanchored_hosts": ["ws23"],
        "chain": [labels[f"chain-{i}"] for i in range(len(CHAIN_STEPS))],
        "tampered_event": labels["tamper-connect"],
        "tampered_accept_event": labels["tamper-accept"],
        "tampered_anchor": f"net_connect:{labels['tamper-connect']}>{labels['tamper-accept']}",
        "tamper_shift_us": TAMPER_SHIFT_US,
    }
    rules = (
        "# Anchor rules: which causal pairs to extract and how long the effect may lag the cause.\n"
        "anchors:\n"
        "  - kind: net_connect\n    bound_s: 0.2\n"
        "  - kind: smb_write\n    bound_s: 1\n"
        "  - kind: kerberos_tgs\n    bound_s: 5\n"
    )
    hosts = (
        "# Clock model. dc01 is the reference; eng11 may drift by up to 50 ppm.\n"
        "reference: dc01\n"
        "window_hours: 6\n"
        f'origin: "{format_ts(START_US)}"\n'
        "hosts:\n"
        "  eng11:\n    drift_ppm_max: 50\n"
    )
    return Scenario(events, truth, rules, hosts)


def write_scenario(scenario: Scenario, out: Path, shuffle_seed: int | None = None) -> None:
    """Write ``logs/<host>.jsonl``, ``rules.yaml``, ``hosts.yaml`` and ``truth.json``.

    Existing ``logs/*.jsonl`` files in ``out`` are removed first, so a re-run never loads
    stale hosts.
    """
    out = Path(out)
    (out / "logs").mkdir(parents=True, exist_ok=True)
    for stale in (out / "logs").glob("*.jsonl"):
        stale.unlink()
    for host in HOSTS:
        lines = [json.dumps(e, sort_keys=True) for e in scenario.events if e["host"] == host]
        if shuffle_seed is not None:
            random.Random(f"{shuffle_seed}:{host}").shuffle(lines)
        (out / "logs" / f"{host}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "rules.yaml").write_text(scenario.rules_yaml, encoding="utf-8")
    (out / "hosts.yaml").write_text(scenario.hosts_yaml, encoding="utf-8")
    (out / "truth.json").write_text(
        json.dumps(scenario.truth, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
