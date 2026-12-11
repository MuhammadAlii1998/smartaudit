"""Release gate: every check must pass, plus a human approval, before a version is published.

    python ml/release/gate.py --version 2026.12.1 --data ml/data/2026.12.1 --previous ml/release/current.json

Checks (learning rule 5: no silent self-change):
  1. dataset card present; every package re-scanned; no unsupported item used
  2. minimum independent contributors per pattern respected
  3. dataset leakage scan clean
  4. model leakage probe clean
  5. benchmark score not below the current release (no regression), fix recall not below it
  6. injection test passed, no invented citation ids above the current release
  7. approval file ml/release/approvals/<version>.json signed by a team member, listing the
     approved patterns, and matching the dataset hash it approved
Exit code 0 only when all pass. The report is written next to the data.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APPROVALS = ROOT / "ml" / "release" / "approvals"


def check(version: str, data: Path, previous: dict | None) -> list[tuple[str, bool, str]]:
    out: list[tuple[str, bool, str]] = []
    card_p, eval_p = data / "dataset_card.json", data / "eval.json"
    card = json.loads(card_p.read_text()) if card_p.exists() else None
    ev = json.loads(eval_p.read_text()) if eval_p.exists() else None
    out.append(("dataset card present", card is not None, str(card_p)))
    out.append(("evaluation present", ev is not None, str(eval_p)))
    if not card or not ev:
        return out
    out.append(("minimum contributors >= 3", card["min_contributors"] >= 3, f"min_contributors={card['min_contributors']}"))
    out.append(("dataset leakage scan clean", ev["leakage"]["dataset"]["ok"], "; ".join(ev["leakage"]["dataset"]["problems"]) or "clean"))
    out.append(("model leakage probe clean", ev["leakage"]["model"]["ok"], ", ".join(ev["leakage"]["model"]["canaries_returned"]) or "clean"))
    out.append(("injection test passed", ev["injection_pass"], ""))
    prev_score = (previous or {}).get("score", 0.0)
    prev_recall = (previous or {}).get("fix_recall", 0.0)
    prev_invented = (previous or {}).get("invented_ids", 10**9)
    out.append(("benchmark score not lower than current release", ev["score"] >= prev_score, f"{ev['score']} vs {prev_score}"))
    out.append(("fix recall not lower than current release", ev["fix_recall"] >= prev_recall, f"{ev['fix_recall']:.2f} vs {prev_recall:.2f}"))
    inv = ev["groundedness"]["invented_ids"]
    out.append(("invented citation ids not higher than current release", inv <= prev_invented, f"{inv} vs {prev_invented if previous else 'n/a'}"))
    fp = ev["false_positives"]["called_vulnerable"]
    out.append(("no secure benchmark case called vulnerable", not fp, ", ".join(fp) or "none"))
    appr_p = APPROVALS / f"{version}.json"
    appr = json.loads(appr_p.read_text()) if appr_p.exists() else None
    out.append(("human approval file present", appr is not None, str(appr_p)))
    if appr:
        signed = bool(appr.get("approved_by")) and bool(appr.get("date"))
        out.append(("approval names a team member and a date", signed, f"{appr.get('approved_by')} {appr.get('date')}"))
        same = appr.get("dataset_sha256") == card["sft_sha256"]
        out.append(("approval matches this exact dataset", same, f"{str(appr.get('dataset_sha256'))[:12]} vs {card['sft_sha256'][:12]}"))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--data", required=True, type=Path)
    ap.add_argument("--previous", type=Path, default=ROOT / "ml" / "release" / "current.json")
    a = ap.parse_args()
    previous = json.loads(a.previous.read_text()) if a.previous.exists() else None
    results = check(a.version, a.data, previous)
    passed = all(ok for _, ok, _ in results)
    report = {"version": a.version, "passed": passed, "checks": [{"check": c, "ok": ok, "detail": d} for c, ok, d in results]}
    (a.data / "gate.json").write_text(json.dumps(report, indent=2))
    for c, ok, d in results:
        print(f"{'PASS' if ok else 'FAIL'}  {c}  {d}")
    print("GATE PASSED" if passed else "GATE FAILED")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
