"""Build the training set and the shared knowledge index from a contribution run.

    python ml/dataset/build_dataset.py --run run.json --out ml/data/<version> [--min-contributors 5]

`run.json` is the export of /v1/admin/runs/<run_id> (contribution service). Steps:
  1. Re-scan every package with the authoritative scanner; drop any that fails (defence in depth).
  2. Keep only evidence-backed items (learning rule 4): exploit trace, failed invariant or user
     confirmation. Tool agreement alone is not enough.
  3. Aggregate by pattern (class, code shape, fix type) and count independent contributors.
     A pattern is used only when at least --min-contributors distinct contributors reported it
     (learning rule 6). Contributor ids are dropped from every output.
  4. Write:
       knowledge_index.json  shared knowledge cases (KB-SH-*) with aggregated statistics only
       patterns_for_review.json  new patterns a team member must approve (learning rule 5)
       sft.jsonl  chat examples: curated benchmark examples (team-written, with code) plus
                  pattern-statistics examples (no code), in the apps' prompt format
       dataset_card.json  counts, thresholds and hashes for the release gate
Packages never contain code, so the only code in sft.jsonl comes from the team's own benchmark.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "contrib"))
from smartaudit_contrib.scanner import evidence_backed, scan  # noqa: E402

SYSTEM = (ROOT / "ml" / "bakeoff" / "system_prompt.txt").read_text()
CURATED = ROOT / "ml" / "dataset" / "curated.jsonl"
CLASS_NAMES = {
    "reentrancy": "Reentrancy", "integer_overflow": "Integer overflow/underflow", "access_control": "Access control",
    "front_running": "Front-running", "denial_of_service": "Denial of service",
}  # fmt: skip


def aggregate(packages: list[dict], min_contributors: int) -> tuple[list[dict], dict]:
    stats = {"packages": len(packages), "rejected_by_scanner": 0, "items": 0, "unsupported_items": 0}
    groups: dict[tuple, dict] = defaultdict(lambda: {"contributors": set(), "n": 0, "fixed": 0, "still": 0, "tools": defaultdict(int), "evidence": defaultdict(int), "severity": []})
    for entry in packages:
        pkg, who = entry["package"], entry["contributor"]
        if scan(pkg):
            stats["rejected_by_scanner"] += 1
            continue
        for it in pkg["items"]:
            stats["items"] += 1
            if not evidence_backed(it):
                stats["unsupported_items"] += 1
                continue
            g = groups[(it["vuln_class"], it["code_shape"], it["fix_type"])]
            g["contributors"].add(who)
            g["n"] += 1
            g["fixed"] += it["rerun_outcome"] == "fixed"
            g["still"] += it["rerun_outcome"] == "still_present"
            g["severity"].append(it["severity"])
            for t in it["detected_by"]:
                g["tools"][t] += 1
            for e in it["evidence"]:
                g["evidence"][e] += 1
    patterns = []
    for (vc, shape, fix), g in sorted(groups.items()):
        n_contrib = len(g["contributors"])
        patterns.append({
            "vuln_class": vc, "code_shape": shape, "fix_type": fix, "reports": g["n"],
            "contributors": n_contrib, "eligible": n_contrib >= min_contributors,
            "detected_by": dict(sorted(g["tools"].items())), "evidence": dict(sorted(g["evidence"].items())),
            "rerun_fixed": g["fixed"], "rerun_still_present": g["still"],
            "median_severity": sorted(g["severity"])[len(g["severity"]) // 2],
        })  # fmt: skip
    stats["patterns"] = len(patterns)
    stats["eligible_patterns"] = sum(p["eligible"] for p in patterns)
    return patterns, stats


def kb_case(i: int, p: dict) -> dict:
    tools = ", ".join(f"{t} ({n})" for t, n in p["detected_by"].items())
    fixed = p["rerun_fixed"]
    tried = fixed + p["rerun_still_present"]
    return {
        "id": f"KB-SH-{i:02d}",
        "vuln_class": p["vuln_class"],
        "pattern": p["code_shape"].replace("-", " "),
        "detected_by": [f"{t}:shared" for t in p["detected_by"]],
        "missed_by": [],
        "fix_type": p["fix_type"],
        "fix": (f"Fix type '{p['fix_type']}' removed the finding in {fixed} of {tried} re-checked cases." if tried else "No re-checked fix yet."),
        "source": "shared",
        "stats": {"reports": p["reports"], "contributors": p["contributors"], "tools": tools},
    }


def pattern_example(case: dict) -> dict:
    """A chat example teaching the shared statistics. Contains no code by construction."""
    q = f"How often is the '{case['pattern']}' pattern ({CLASS_NAMES[case['vuln_class']]}) confirmed, and which fix works?"
    a = (f"Shared audits report this pattern {case['stats']['reports']} times from {case['stats']['contributors']} independent users; "
         f"it was found by {case['stats']['tools']} [{case['id']}]. {case['fix']} [{case['id']}]. "
         "Check your own contract with the tools before relying on this [T:slither].")  # fmt: skip
    return {"messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": q}, {"role": "assistant", "content": a}], "source": "shared-pattern"}


def build(run: dict, out: Path, min_contributors: int, approved: set[str] | None = None) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    patterns, stats = aggregate(run["packages"], min_contributors)
    eligible = [p for p in patterns if p["eligible"]]
    key = lambda p: f"{p['vuln_class']}|{p['code_shape']}|{p['fix_type']}"  # noqa: E731
    review = [{"key": key(p), **p} for p in eligible]
    (out / "patterns_for_review.json").write_text(json.dumps(review, indent=2))
    # Only patterns a team member approved go into the index and the training data.
    use = [p for p in eligible if approved is not None and key(p) in approved]
    cases = [kb_case(i + 1, p) for i, p in enumerate(use)]
    (out / "knowledge_index.json").write_text(json.dumps({"version": out.name, "cases": cases}, indent=2))
    lines = []
    if CURATED.exists():
        lines += [json.loads(line) for line in CURATED.read_text().splitlines() if line.strip()]
    lines += [pattern_example(c) for c in cases]
    sft = "\n".join(json.dumps(x) for x in lines) + "\n"
    (out / "sft.jsonl").write_text(sft)
    card = {
        "version": out.name, "run_id": run.get("run_id"), "min_contributors": min_contributors, **stats,
        "approved_patterns": len(use), "curated_examples": sum(1 for x in lines if x.get("source") == "curated"),
        "pattern_examples": len(cases), "sft_sha256": hashlib.sha256(sft.encode()).hexdigest(),
    }  # fmt: skip
    (out / "dataset_card.json").write_text(json.dumps(card, indent=2))
    return card


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--min-contributors", type=int, default=5)
    ap.add_argument("--approved", type=Path, help="approval file (ml/release/approvals/<version>.json)")
    a = ap.parse_args()
    approved = None
    if a.approved and a.approved.exists():
        approved = set(json.loads(a.approved.read_text()).get("approved_patterns", []))
    card = build(json.loads(a.run.read_text()), a.out, a.min_contributors, approved)
    print(json.dumps(card, indent=2))


if __name__ == "__main__":
    main()
