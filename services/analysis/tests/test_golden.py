"""Golden regression: rerun all three tools on the benchmark and compare with benchmarks/golden/results.json.

About 15 minutes; runs only with Docker images and SMARTAUDIT_SLOW=1 (CI: weekly and on demand)."""

import json

import pytest

from smartaudit_analysis import golden

pytestmark = [pytest.mark.docker, pytest.mark.slow]


def test_golden_matches_recorded_results(monkeypatch):
    monkeypatch.setenv("SMARTAUDIT_SANDBOX", "docker")
    recorded = json.loads((golden.GOLDEN / "results.json").read_text())
    fresh = golden.run(save_reports=False)
    assert golden.comparable(fresh) == golden.comparable(recorded)
