import json

import pytest

from smartaudit_analysis.config import config_dir, ranking_config
from smartaudit_analysis.merge import merge_findings, score
from smartaudit_analysis.schema import Finding, VulnClass


def F(tool, **kw):
    base = dict(
        title="t", vuln_class=VulnClass.REENTRANCY, file="V.sol", line=10, contract="V",
        function="withdraw", severity=4, evidence="e", tool=tool, check="c",
    )  # fmt: skip
    base.update(kw)
    return Finding(**base)


def test_score_formula_matches_spec():
    # S = 0.4*(sev/4) + 0.3*(tools/3) + 0.3*(exploit)
    assert score(4, 1, False) == pytest.approx(0.4 + 0.1)
    assert score(4, 3, True) == pytest.approx(1.0)
    assert score(2, 2, False) == pytest.approx(0.2 + 0.2)
    assert score(1, 1, True) == pytest.approx(0.1 + 0.1 + 0.3)


def test_weights_come_from_config_file():
    cfg = json.loads((config_dir() / "ranking.json").read_text())
    assert cfg["weights"] == ranking_config()["weights"]
    custom = {**cfg, "weights": {"severity": 1.0, "tools": 0.0, "evidence": 0.0}}
    assert score(2, 3, True, custom) == pytest.approx(0.5)


def test_same_function_across_tools_merges():
    m = merge_findings([F("slither", line=12), F("mythril", line=15, exploit_backed=True), F("echidna", line=None)])
    assert len(m) == 1
    assert m[0].tools == ["echidna", "mythril", "slither"]
    assert m[0].exploit_backed
    assert m[0].score == pytest.approx(1.0)
    assert m[0].line == 12


def test_different_classes_stay_apart():
    m = merge_findings([F("slither"), F("mythril", vuln_class=VulnClass.ACCESS_CONTROL)])
    assert len(m) == 2


def test_different_functions_stay_apart():
    m = merge_findings([F("slither", function="withdraw"), F("mythril", function="claim")])
    assert len(m) == 2


def test_line_window_when_function_unknown():
    a = F("slither", function=None, line=10)
    b = F("mythril", function=None, line=13)
    c = F("mythril", function=None, line=30)
    m = merge_findings([a, b, c])
    assert sorted(len(x.members) for x in m) == [1, 2]


def test_other_class_needs_same_check():
    a = F("slither", vuln_class=VulnClass.OTHER, check="naming-convention", severity=1)
    b = F("slither", vuln_class=VulnClass.OTHER, check="solc-version", severity=1)
    assert len(merge_findings([a, b])) == 2


def test_ranked_descending_and_ids_stable():
    low = F("slither", severity=1, function="a")
    high = F("mythril", severity=4, function="b", exploit_backed=True)
    m1 = merge_findings([low, high])
    m2 = merge_findings([high, low])
    assert [x.score for x in m1] == sorted([x.score for x in m1], reverse=True)
    assert [x.id for x in m1] == [x.id for x in m2]


def test_echidna_invariant_attaches_by_contract():
    s = F("slither", function="withdraw")
    e = F("echidna", function=None, line=None, contract="V", check="echidna_reentrancy_V", exploit_backed=True)
    other = F("echidna", function=None, line=None, contract="W", check="echidna_reentrancy_W", exploit_backed=True)
    m = merge_findings([s, e, other])
    assert len(m) == 2
    v = next(x for x in m if x.contract == "V")
    assert v.tools == ["echidna", "slither"]
