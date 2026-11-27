# skewbound

[![CI](https://github.com/SlateGitOrg/skewbound/actions/workflows/ci.yml/badge.svg)](https://github.com/SlateGitOrg/skewbound/actions/workflows/ci.yml)

![skewbound](assets/hero.png)

skewbound bounds the clock offset of every host in a multi-host incident timeline. It turns causal
log anchors (a connection logged on one host and accepted on another, a file written over SMB and
created on the target, a Kerberos ticket and the logon that used it) into difference constraints,
solves them with Bellman-Ford to get the exact feasible offset interval per host, and names the
log entries that contradict each other when no offset can explain them. The corrected timeline
only claims "before" or "after" when the corrected intervals do not overlap. The data in this
repository is synthetic, produced by a seeded generator.

## The problem

In a multi-host intrusion the jump host, engineering workstations, a plant historian and the domain
controller each keep their own clock: some are offset, one drifts, one writes local time labelled as
UTC. Merging the logs by raw timestamp puts effects before causes (a remote logon before the
connection that carried it), so the lateral-movement order in the report is wrong. The usual fix is
one guessed offset per host, which says nothing about how certain the corrected order is, and a
single doctored log entry quietly skews the guess.

skewbound treats each anchor as a hard physical bound: a packet cannot be accepted before it was
sent, nor later than the stated latency. The result is an interval per host, not an estimate.

## How it works

Sign convention: `logged = true + offset(host)`. An anchor "A happened before B, by at most L"
means `0 <= true_B - true_A <= L`. With `d = logged_B - logged_A` that is two difference constraints,
`o_B - o_A <= d` and `o_A - o_B <= L - d`, i.e. two weighted edges. A reference host (default
`dc01`) is fixed at 0.

```mermaid
flowchart LR
    A["Per-host JSONL logs"] --> B["Anchor extraction<br/>YAML rules"]
    B --> C["Difference-constraint graph<br/>one variable per host or window"]
    C --> D{"Bellman-Ford"}
    D -- "negative cycle" --> E["Conflict report<br/>cycle mapped to log entries"]
    E -- "--drop-conflicts" --> C
    D -- "feasible" --> F["Offset intervals<br/>per host and window"]
    F --> G["Corrected timeline<br/>before / after / undetermined"]
```

* Built-in anchor kinds: `net_connect` to `net_accept` on the 5-tuple (repeated tuples are paired
  in order of occurrence, bound 0.2 s), `smb_write` to `file_create` on path and SHA-256 (1 s),
  `kerberos_tgs` to `logon` on ticket id (5 s). Bounds and custom pairs are set in a YAML rule file.
* Limitation: pairing a repeated key by occurrence index is only sound when every `from` event of
  that key has its `to` event. One lost or extra event shifts every later pair of the key and can
  give false contradictions or wrong bounds. A key whose `from` and `to` counts differ is reported
  as `skewbound: warning: ...` on stderr (and in `Analysis.warnings`); its pairs are still built by
  index, so check the logs of that key before trusting the result.
* A host with `drift_ppm_max` in the config gets one variable per window (default 6 h, the offset
  at the window midpoint). Anchor constraints inside such a window are widened by `rho*W/2` per
  drifting endpoint, and adjacent windows are linked by `|o_w - o_{w+1}| <= rho*W`.
* The solver returns `[-d(x -> ref), d(ref -> x)]` for every variable. A host with no constraint path
  to the reference is `unanchored` with an unbounded interval, never 0.
* On a negative cycle the cycle's edges are mapped back to anchor and event ids.
  `--drop-conflicts` tries each anchor on the cycle in turn, removes the one whose removal makes the
  system feasible (ties: largest violation, then anchor id) and re-solves.
* Every event gets the interval `[ts - hi, ts - lo]`. `order A B` answers `before`, `after` or
  `undetermined`; two events on one fixed-offset host are ordered by their logged times.

## Quick start

Python 3.12 or newer.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

skewbound demo                        # generate the seeded scenario under .tmp/demo and analyse it
skewbound demo --json                 # same, machine readable and byte-stable

# the individual stages, on the scenario the demo wrote
skewbound anchors  --data .tmp/demo --limit 5
skewbound solve    --data .tmp/demo                    # exits 2 and names the contradiction
skewbound solve    --data .tmp/demo --drop-conflicts --windows
skewbound timeline --data .tmp/demo --drop-conflicts --host eng07 --limit 10
skewbound order    --data .tmp/demo --drop-conflicts jump01-00200 hist01-00208
```

Your own data: one `*.jsonl` file per host in `DATA/logs/` with
`{"id", "host", "ts", "kind", "fields"}` per line (`ts` is UTC ISO-8601 with microseconds),
`DATA/rules.yaml` for the anchor rules and `DATA/hosts.yaml` for the reference host, window size and
`drift_ppm_max`. `skewbound demo` writes all of these, so they double as a template.

## Example output

Output of `skewbound demo` (seed 1414: 72 hours, 3,034 events, 153 anchors; true offsets are
`jump01` -97.250 s, `eng07` +312.004 s, `hist01` +3600 s, `eng11` +4.5 s drifting +40 ppm, `ws23` none):

```text
skewbound demo: seed 1414, 3034 events on 6 hosts, 153 anchors
planted anti-forensic edit: eng07-00252 (logged 600.000000 s early)

Conflicts: 1 negative cycle(s)
  cycle 1: 599.792310 s of contradiction over hosts eng07, hist01
    anchors: smb_write:eng07-00037>hist01-00030; net_connect:eng07-00252>hist01-00275
    events : eng07-00037, eng07-00252, hist01-00030, hist01-00275
  dropped anchor net_connect:eng07-00252>hist01-00275 (outlier by 599.792310 s)

Offset intervals (seconds, logged = true + offset)
host    status      windows  anchors  lo           hi           width
------  ----------  -------  -------  -----------  -----------  ---------
dc01    reference   -        140      0.000000     0.000000     0.000000
eng07   anchored    -        41       311.986269   312.007843   0.021574
eng11   anchored    12       53       4.547660     14.989785    10.442125
hist01  anchored    -        35       3599.974509  3600.009298  0.034789
jump01  anchored    -        35       -97.264196   -97.242182   0.022014
ws23    unanchored  -        0        -inf         +inf         unbounded

Attacker chain in raw timestamp order (step = true order)
rank  step  event         kind                    logged                       note
----  ----  ------------  ----------------------  ---------------------------  ------------
1     1     jump01-00200  remote_logon            2026-03-03T05:58:22.750000Z
2     2     jump01-00201  credential_access       2026-03-03T05:59:22.750000Z
3     3     jump01-00203  smb_session_open        2026-03-03T06:00:22.750000Z
4     4     eng07-00192   service_install         2026-03-03T06:08:32.004000Z
5     6     eng11-00212   remote_logon            2026-03-03T06:15:08.856000Z  <- inversion
6     7     dc01-00257    directory_replication   2026-03-03T06:16:40.000000Z  <- inversion
7     8     dc01-00258    ticket_request_anomaly  2026-03-03T06:18:20.000000Z  <- inversion
8     5     hist01-00208  remote_logon            2026-03-03T07:10:00.000000Z  <- inversion
raw inversions: 3
  step 5 (hist01-00208) was logged after step 6 (eng11-00212)
  step 5 (hist01-00208) was logged after step 7 (dc01-00257)
  step 5 (hist01-00208) was logged after step 8 (dc01-00258)

Attacker chain in corrected order
rank  step  event         host    true time lies in
----  ----  ------------  ------  ----------------------------------------------------------
1     1     jump01-00200  jump01  2026-03-03T05:59:59.992182Z .. 2026-03-03T06:00:00.014196Z
2     2     jump01-00201  jump01  2026-03-03T06:00:59.992182Z .. 2026-03-03T06:01:00.014196Z
3     3     jump01-00203  jump01  2026-03-03T06:01:59.992182Z .. 2026-03-03T06:02:00.014196Z
4     4     eng07-00192   eng07   2026-03-03T06:03:19.996157Z .. 2026-03-03T06:03:20.017731Z
5     5     hist01-00208  hist01  2026-03-03T06:09:59.990702Z .. 2026-03-03T06:10:00.025491Z
6     6     eng11-00212   eng11   2026-03-03T06:14:58.832839Z .. 2026-03-03T06:15:00.770481Z
7     7     dc01-00257    dc01    2026-03-03T06:16:40.000000Z .. 2026-03-03T06:16:40.000000Z
8     8     dc01-00258    dc01    2026-03-03T06:18:20.000000Z .. 2026-03-03T06:18:20.000000Z
corrected inversions: 0
consecutive pairs: before, before, before, before, before, before, before (all before)

ws23 vs jump01-00200: undetermined (ws23 is unanchored, so its clock is unconstrained)
```

The intervals contain the generator's true offsets (`tests/test_scenario.py` checks this for every
host and every `eng11` window). The anti-forensic edit moved one `eng07` event 600 s back; the
solver finds the 599.79 s contradiction between its anchor and the SMB anchors, and drops exactly
that anchor.

## Design decisions

* **Integer microseconds everywhere.** Timestamps, bounds and edge weights are Python ints, so
  intervals are exact and a byte-identical JSON report is possible. Floats only appear as
  `+/-inf` for unbounded sides. The cost is that YAML decimals are converted exactly
  (`0.2` becomes 200000) and drift widening is rounded up, which can only widen a bound.
* **Hard bounds, no averaging.** An anchor is a constraint, not a sample. A wrong anchor makes the
  system infeasible and is reported, instead of shifting an average. The price is that one bad
  anchor stops the solve until it is dropped; `--drop-conflicts` makes that decision explicit and
  logs it.
* **Windowed drift instead of a drift-rate variable.** A linear rate would need a two-variable
  constraint (not a difference constraint). Per-window offsets plus widening keep the problem a pure
  shortest-path one, at the price of intervals about `rho*W` wide for a drifting host.
* **Three-valued ordering.** `before` and `after` are asserted only when true-time intervals do
  not overlap, so an unanchored host is never ordered against another host's events. The
  corrected timeline's sort by interval midpoint is a reading aid, not a claim.
* **Greedy conflict resolution.** Dropping works one negative cycle at a time with leave-one-out
  on that cycle. With several independent contradictions it falls back to the anchor whose
  removal leaves the least negative cycle. It is deterministic and explainable but not a minimum
  feedback set.
* **Known limitation: drifting hosts order coarsely.** Events of a drifting host in the same window
  share one offset variable whose interval is about `rho*W` wide (about 1 s for 50 ppm and 6 h), so
  two such events are `undetermined` unless their logged times differ by more than that.
* **Bellman-Ford over Floyd-Warshall.** BF is `O(VE)` and gives cycles for free; Floyd-Warshall
  (`O(V^3)`) is used only in the tests as an independent check.

## Testing

```bash
pip install -e ".[dev]"
pytest -q
```

96 tests, all passing, including three Hypothesis properties (200 examples each): two compare the
Bellman-Ford bounds with a Floyd-Warshall solution on random consistent systems of up to 8
variables and check that adding a consistent anchor never widens an interval, and the third checks
antisymmetry of the ordering on the seeded scenario. Scenario tests recover the planted evidence: true offsets
inside the intervals, `jump01`/`eng07`/`hist01` at most 0.4 s wide, `ws23` unanchored, the attacker
chain with 3 raw and 0 corrected inversions, and the tampered anchor as the only dropped one.

## Project layout

```text
src/skewbound/
  timeutil.py    exact microsecond parsing and formatting
  events.py      JSONL loader, schema validation, total sort key
  anchors.py     YAML rules and anchor extraction
  model.py       variables, windows, difference-constraint graph
  solve.py       Bellman-Ford: negative cycles and tight intervals
  conflicts.py   cycle to log entries, leave-one-out dropping
  order.py       corrected intervals and three-valued comparison
  synth.py       seeded scenario generator with ground truth
  pipeline.py    load, extract, model, solve
  render.py      text tables and JSON payloads
  cli.py         skewbound command
tests/           unit, property and scenario tests
```

## License

MIT
