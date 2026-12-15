"""Golden run: audit every benchmark contract and record which tool detects which case.

    python -m smartaudit_analysis.golden            # run and write benchmarks/golden/results.json + RESULTS.md
    python -m smartaudit_analysis.golden --check    # run and compare with the recorded results
    python -m smartaudit_analysis.golden --depth quick   # quick limits; writes results-quick.json + QUICK.md

A tool detects a case when it reports a finding of the case's class (severity >= 2) on the same
contract and, when the case names one, the same function. Echidna invariants on the generated
harness name the target contract; for a user-written harness the case contract is matched against
the harness's target, so there any falsified property counts as Echidna's detection.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .config import REPO_ROOT
from .pipeline import analyse
from .schema import Finding, SourceFile

BENCH = REPO_ROOT / "benchmarks" / "contracts"
GOLDEN = REPO_ROOT / "benchmarks" / "golden"
TOOLS = ("slither", "mythril", "echidna")


def _matches(f: Finding, case: dict, user_harness: bool) -> bool:
    if f.tool == "echidna" and user_harness:
        # A hand-written harness only reports that an invariant broke; any falsified property counts.
        return f.exploit_backed
    if f.vuln_class.value != case["class"] or f.severity < 2:
        return False
    if f.contract and f.contract != case["contract"]:
        return False
    if case.get("function") and f.function and f.function != case["function"]:
        return False
    return f.contract == case["contract"] or f.contract is None


def run(only: list[str] | None = None, save_reports: bool = True, depth: str = "full") -> dict:
    cases = json.loads((GOLDEN / "cases.json").read_text())["files"]
    out = {"generated": time.strftime("%Y-%m-%d"), "depth": depth, "files": {}}
    for rel, file_cases in cases.items():
        if only and rel not in only:
            continue
        src = (BENCH / rel).read_text()
        t0 = time.time()
        rep = analyse([SourceFile(path=Path(rel).name, content=src)], parallel=True, depth=depth)
        user_harness = "function echidna_" in src
        entry = {
            "solc": rep.compile.solc_version,
            "seconds": round(time.time() - t0, 1),
            "tool_status": {t: (rep.tools[t].status if t in rep.tools else "missing") for t in TOOLS},
            "tool_seconds": {t: rep.tools[t].duration_s for t in TOOLS if t in rep.tools},
            "cases": {},
        }
        for case in file_cases:
            detected = {
                t: any(_matches(f, case, user_harness) for f in (rep.tools[t].findings if t in rep.tools else []))
                for t in TOOLS
            }
            merged_hit = any(
                m.vuln_class.value == case["class"] and m.contract in (case["contract"], None) and m.severity >= 2
                and (not case.get("function") or m.function in (case["function"], None))
                for m in rep.merged
            )  # fmt: skip
            entry["cases"][case["id"]] = {
                "vulnerable": case["vulnerable"],
                "class": case["class"],
                "detected_by": [t for t, v in detected.items() if v],
                "merged_report": merged_hit,
            }
        out["files"][rel] = entry
        if not save_reports:
            print(f"{rel}: {entry['seconds']}s {entry['tool_status']}", file=sys.stderr, flush=True)
            continue
        reports = GOLDEN / "reports"
        reports.mkdir(exist_ok=True)
        slim = rep.model_dump(mode="json")
        for t in slim["tools"].values():
            t["raw_output"] = t["raw_output"][-4000:]  # keep the repository small
        (reports / (rel.replace("/", "__") + ".json")).write_text(json.dumps(slim, indent=1) + "\n")
        print(f"{rel}: {entry['seconds']}s {entry['tool_status']}", file=sys.stderr, flush=True)
    return out


def summary(results: dict) -> dict:
    s = {t: {"tp": 0, "fn": 0, "fp": 0, "tn": 0} for t in (*TOOLS, "merged")}
    for entry in results["files"].values():
        for c in entry["cases"].values():
            for t in (*TOOLS, "merged"):
                hit = c["merged_report"] if t == "merged" else t in c["detected_by"]
                key = ("tp" if hit else "fn") if c["vulnerable"] else ("fp" if hit else "tn")
                s[t][key] += 1
    return s


def markdown(results: dict) -> str:
    lines = [
        "# Golden results",
        "",
        f"Generated {results['generated']} by `python -m smartaudit_analysis.golden` with the Docker tool images.",
        "Real tool output on the benchmark contracts (most are substitutes; see benchmarks/README.md).",
        "",
        "| File | Case | Vulnerable | Slither | Mythril | Echidna | Merged report |",
        "|------|------|-----------|---------|---------|---------|---------------|",
    ]
    for rel, e in results["files"].items():
        for cid, c in e["cases"].items():
            def cell(t: str) -> str:
                status = e["tool_status"][t]
                if status not in ("ok",):
                    return f"({status})"
                hit = t in c["detected_by"]
                if c["vulnerable"]:
                    return "found" if hit else "missed"
                return "FALSE POSITIVE" if hit else "clean"
            merged = ("found" if c["merged_report"] else "missed") if c["vulnerable"] else ("FALSE POSITIVE" if c["merged_report"] else "clean")
            lines.append(f"| {rel} | {cid} | {'yes' if c['vulnerable'] else 'no'} | {cell('slither')} | {cell('mythril')} | {cell('echidna')} | {merged} |")
    s = summary(results)
    lines += ["", "| Tool | Found | Missed | False positives | Clean secure cases |", "|---|---|---|---|---|"]
    for t, v in s.items():
        lines.append(f"| {t} | {v['tp']} | {v['fn']} | {v['fp']} | {v['tn']} |")
    lines += ["", "Run time per file (seconds): " + ", ".join(f"{k} {v['seconds']}" for k, v in results["files"].items())]
    return "\n".join(lines) + "\n"


def comparable(results: dict) -> dict:
    return {
        rel: {cid: sorted(c["detected_by"]) for cid, c in e["cases"].items()} for rel, e in results["files"].items()
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--depth", choices=["quick", "full"], default="full")
    a = ap.parse_args()
    if a.depth == "quick":
        # Measures what the quick limits miss compared with the recorded full run; reports are not saved.
        results = run(a.only, save_reports=False, depth="quick")
        (GOLDEN / "results-quick.json").write_text(json.dumps(results, indent=2) + "\n")
        (GOLDEN / "QUICK.md").write_text(markdown(results).replace("# Golden results", "# Golden results, quick audit", 1))
        print(markdown(results))
        return
    results = run(a.only)
    if a.check:
        recorded = json.loads((GOLDEN / "results.json").read_text())
        want, got = comparable(recorded), comparable(results)
        diffs = [
            f"{rel}/{cid}: recorded {want[rel][cid]} now {got[rel][cid]}"
            for rel in got for cid in got[rel] if want.get(rel, {}).get(cid) != got[rel][cid]
        ]  # fmt: skip
        if diffs:
            print("Golden results changed:\n" + "\n".join(diffs))
            sys.exit(1)
        print("Golden results match.")
        return
    (GOLDEN / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    (GOLDEN / "RESULTS.md").write_text(markdown(results))
    print(markdown(results))


if __name__ == "__main__":
    main()
