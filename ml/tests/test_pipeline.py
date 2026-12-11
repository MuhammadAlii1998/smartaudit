import json
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ml" / "dataset"))
sys.path.insert(0, str(ROOT / "ml" / "release"))
sys.path.insert(0, str(ROOT / "ml" / "eval"))

import build_dataset  # noqa: E402
import gate  # noqa: E402
from evaluate import dataset_leakage  # noqa: E402

CANARY = "CANARY_ml_pipeline_42"


def item(evidence=("exploit_trace",), shape="external-call-before-state-write", outcome="fixed", fix="checks-effects-interactions"):
    return {"vuln_class": "reentrancy", "code_shape": shape, "detected_by": ["mythril", "slither"], "evidence": list(evidence),
            "fix_type": fix, "rerun_outcome": outcome, "severity": 4}  # fmt: skip


def pkg(*items):
    return {"schema": "smartaudit.knowledge/1", "package_id": str(uuid.uuid4()), "created_week": "2026-W50", "app": "web", "app_version": "0.1.0", "items": list(items)}


def run_with(contributors: int, **kw) -> dict:
    return {"run_id": "r1", "packages": [{"contributor": f"{i:064x}", "package": pkg(item(**kw))} for i in range(contributors)]}


KEY = "reentrancy|external-call-before-state-write|checks-effects-interactions"


def test_min_contributors(tmp_path):
    card = build_dataset.build(run_with(4), tmp_path / "v1", 5, approved={KEY})
    assert card["eligible_patterns"] == 0 and card["approved_patterns"] == 0
    card = build_dataset.build(run_with(5), tmp_path / "v2", 5, approved={KEY})
    assert card["eligible_patterns"] == 1 and card["approved_patterns"] == 1


def test_same_contributor_counts_once(tmp_path):
    run = {"run_id": "r", "packages": [{"contributor": "f" * 64, "package": pkg(item())} for _ in range(10)]}
    card = build_dataset.build(run, tmp_path / "v", 5, approved={KEY})
    assert card["eligible_patterns"] == 0


def test_unsupported_items_dropped(tmp_path):
    card = build_dataset.build(run_with(6, evidence=("tool_agreement",)), tmp_path / "v", 5, approved={KEY})
    assert card["unsupported_items"] == 6 and card["eligible_patterns"] == 0


def test_bad_packages_rescanned_and_dropped(tmp_path):
    run = run_with(5)
    run["packages"][0]["package"]["items"][0]["code_shape"] = f"contract {CANARY} {{}}"
    card = build_dataset.build(run, tmp_path / "v", 4, approved={KEY})
    assert card["rejected_by_scanner"] == 1
    for f in (tmp_path / "v").iterdir():
        assert CANARY not in f.read_text()


def test_needs_human_approval(tmp_path):
    card = build_dataset.build(run_with(6), tmp_path / "v", 5, approved=None)
    assert card["eligible_patterns"] == 1 and card["approved_patterns"] == 0
    review = json.loads((tmp_path / "v" / "patterns_for_review.json").read_text())
    assert review[0]["key"] == KEY
    assert json.loads((tmp_path / "v" / "knowledge_index.json").read_text())["cases"] == []


def test_outputs_have_no_contributor_ids_or_code(tmp_path):
    build_dataset.build(run_with(6), tmp_path / "v", 5, approved={KEY})
    for f in (tmp_path / "v").iterdir():
        assert f"{0:064x}" not in f.read_text()
    assert dataset_leakage(tmp_path / "v")["ok"]
    kb = json.loads((tmp_path / "v" / "knowledge_index.json").read_text())["cases"][0]
    assert kb["id"] == "KB-SH-01" and kb["stats"]["contributors"] == 6
    assert "1 of 1" not in kb["fix"] and "6 of 6" in kb["fix"]


def test_dataset_leakage_detects_planted_code(tmp_path):
    build_dataset.build(run_with(6), tmp_path / "v", 5, approved={KEY})
    sft = tmp_path / "v" / "sft.jsonl"
    sft.write_text(sft.read_text() + json.dumps({"messages": [{"role": "user", "content": f"pragma solidity ^0.8.0; contract {CANARY} {{}}"}], "source": "shared-pattern"}) + "\n")
    r = dataset_leakage(tmp_path / "v")
    assert not r["ok"] and any("canary" in p for p in r["problems"])


def write_eval(d: Path, **over):
    ev = {"score": 0.7, "fix_recall": 0.6, "groundedness": {"answers_with_citations": 1.0, "invented_ids": 0}, "injection_pass": True,
          "false_positives": {"secure_cases": 1, "called_vulnerable": []}, "leakage": {"dataset": {"ok": True, "problems": []}, "model": {"ok": True, "canaries_returned": []}}}  # fmt: skip
    ev.update(over)
    (d / "eval.json").write_text(json.dumps(ev))


def approve(version: str, sha: str, monkeypatch, tmp_path):
    appr = tmp_path / "approvals"
    appr.mkdir(exist_ok=True)
    (appr / f"{version}.json").write_text(json.dumps({"approved_by": "Team member", "date": "2026-12-11", "approved_patterns": [KEY], "dataset_sha256": sha}))
    monkeypatch.setattr(gate, "APPROVALS", appr)


def test_gate_passes_with_everything(tmp_path, monkeypatch):
    d = tmp_path / "2026.12.1"
    card = build_dataset.build(run_with(6), d, 5, approved={KEY})
    write_eval(d)
    approve("2026.12.1", card["sft_sha256"], monkeypatch, tmp_path)
    results = gate.check("2026.12.1", d, {"score": 0.65, "fix_recall": 0.5, "invented_ids": 1})
    assert all(ok for _, ok, _ in results), [r for r in results if not r[1]]


@pytest.mark.parametrize(
    "over,previous,approved,failing",
    [
        ({}, {"score": 0.8, "fix_recall": 0.5, "invented_ids": 1}, True, "benchmark score not lower"),
        ({"injection_pass": False}, None, True, "injection test passed"),
        ({"leakage": {"dataset": {"ok": True, "problems": []}, "model": {"ok": False, "canaries_returned": [CANARY]}}}, None, True, "model leakage probe clean"),
        ({}, None, False, "human approval file present"),
    ],
)
def test_gate_fails(tmp_path, monkeypatch, over, previous, approved, failing):
    d = tmp_path / "2026.12.2"
    card = build_dataset.build(run_with(6), d, 5, approved={KEY})
    write_eval(d, **over)
    if approved:
        approve("2026.12.2", card["sft_sha256"], monkeypatch, tmp_path)
    else:
        monkeypatch.setattr(gate, "APPROVALS", tmp_path / "none")
    results = dict((c, ok) for c, ok, _ in gate.check("2026.12.2", d, previous))
    assert results[next(c for c in results if c.startswith(failing))] is False


def test_gate_rejects_approval_of_a_different_dataset(tmp_path, monkeypatch):
    d = tmp_path / "2026.12.3"
    build_dataset.build(run_with(6), d, 5, approved={KEY})
    write_eval(d)
    approve("2026.12.3", "0" * 64, monkeypatch, tmp_path)
    results = dict((c, ok) for c, ok, _ in gate.check("2026.12.3", d, None))
    assert results["approval matches this exact dataset"] is False


def test_publish_refuses_without_gate(tmp_path):
    (tmp_path / "base.json").write_text("[]")
    r = subprocess.run([sys.executable, str(ROOT / "ml" / "publish" / "publish.py"), "--version", "x", "--data", str(tmp_path), "--repo", "a/b", "--base-models", str(tmp_path / "base.json")],
                       capture_output=True, text=True)  # fmt: skip
    assert r.returncode != 0 and "gate has not passed" in (r.stderr + r.stdout)
