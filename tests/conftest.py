import json
from dataclasses import replace
from pathlib import Path

import pytest

from skewbound.events import Event
from skewbound.pipeline import Analysis, Dataset, analyze, load_dataset
from skewbound.synth import build_scenario, write_scenario


def pytest_configure(config) -> None:
    """Keep pytest temp files inside the repo's git-ignored .tmp/, creating it on a fresh clone."""
    if config.option.basetemp is None:
        root = Path(__file__).resolve().parent.parent / ".tmp"
        root.mkdir(exist_ok=True)
        config.option.basetemp = root / "pytest"


@pytest.fixture(scope="session")
def scenario_dir(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("scenario")
    write_scenario(build_scenario(), out)
    return out


@pytest.fixture(scope="session")
def truth(scenario_dir) -> dict:
    return json.loads((scenario_dir / "truth.json").read_text())


@pytest.fixture(scope="session")
def dataset(scenario_dir) -> Dataset:
    return load_dataset(scenario_dir)


@pytest.fixture(scope="session")
def clean_dataset(dataset, truth) -> Dataset:
    kept = [e for e in dataset.events if e.id != truth["tampered_event"]]
    return replace(dataset, events=kept)


@pytest.fixture(scope="session")
def clean(clean_dataset) -> Analysis:
    return analyze(clean_dataset)


@pytest.fixture(scope="session")
def tampered(dataset) -> Analysis:
    return analyze(dataset)


@pytest.fixture(scope="session")
def dropped(dataset) -> Analysis:
    return analyze(dataset, drop_conflicts=True)


def make_event(event_id: str, host: str, ts: int, kind: str = "x", **fields) -> Event:
    return Event(event_id, host, ts, kind, fields)
