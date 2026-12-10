import json
import shutil
from pathlib import Path

import pytest

from igp.sample import build, simulate_decisions

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def sample_dir(tmp_path_factory) -> Path:
    d = tmp_path_factory.mktemp("sample")
    build(d)
    simulate_decisions(d, "2026Q4")
    simulate_decisions(d, "2026Q4", final=True)
    return d


@pytest.fixture
def work_dir(sample_dir, tmp_path) -> Path:
    """A private copy of the sample, safe to edit in a test."""
    d = tmp_path / "data"
    shutil.copytree(sample_dir, d)
    return d


@pytest.fixture(scope="session")
def scenario(sample_dir) -> dict:
    """Names the sample generator planted (frontdesk orphan, rogue admin, ...)."""
    return json.loads((sample_dir / "scenario.json").read_text())
