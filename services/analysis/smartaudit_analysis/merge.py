"""Merge duplicate findings across tools and rank them by the priority score.

S = w_s * (severity / 4) + w_t * (tools reporting / 3) + w_e * (1 if exploit-backed else 0)

Two findings are the same issue when they share a vulnerability class and a file, and either
name the same function, or sit within `line_window` lines of each other. Findings in class
`other` merge only when they also share the tool rule id, so unrelated notes stay separate.
"""

from __future__ import annotations

import hashlib

from .config import ranking_config
from .schema import Finding, MergedFinding, VulnClass


def score(severity: int, n_tools: int, exploit_backed: bool, cfg: dict | None = None) -> float:
    cfg = cfg or ranking_config()
    w = cfg["weights"]
    s = (
        w["severity"] * (severity / cfg["max_severity"])
        + w["tools"] * (min(n_tools, cfg["tool_count"]) / cfg["tool_count"])
        + w["evidence"] * (1.0 if exploit_backed else 0.0)
    )
    return round(s, 4)


def _same_issue(a: Finding, b: Finding, window: int) -> bool:
    if a.vuln_class != b.vuln_class:
        return False
    if a.file and b.file and a.file != b.file:
        return False
    if a.vuln_class == VulnClass.OTHER and a.check != b.check:
        return False
    if a.contract and b.contract and a.contract != b.contract:
        return False
    if a.function and b.function:
        return a.function == b.function
    if a.line is not None and b.line is not None:
        return abs(a.line - b.line) <= window
    # One side has no location (e.g. an Echidna invariant on the whole contract): same class
    # and same contract is enough, because the invariant was built for that class.
    return a.contract is not None and a.contract == b.contract


def merge_findings(findings: list[Finding], cfg: dict | None = None) -> list[MergedFinding]:
    cfg = cfg or ranking_config()
    window = cfg["merge"]["line_window"]
    groups: list[list[Finding]] = []
    # Located findings first, so location-less invariants attach to an existing group.
    ordered = sorted(findings, key=lambda f: (f.line is None, f.function is None))
    for f in ordered:
        for g in groups:
            if any(_same_issue(f, m, window) for m in g):
                g.append(f)
                break
        else:
            groups.append([f])

    merged = []
    for g in groups:
        tools = sorted({m.tool for m in g})
        sev = max(m.severity for m in g)
        exploit = any(m.exploit_backed for m in g)
        lead = max(g, key=lambda m: (m.severity, m.line is not None, m.tool == "mythril"))
        located = [m for m in g if m.line is not None]
        line = min(m.line for m in located) if located else None
        func = next((m.function for m in g if m.function), None)
        contract = next((m.contract for m in g if m.contract), None)
        file = next((m.file for m in g if m.file), None)
        key = f"{lead.vuln_class.value}|{file}|{contract}|{func}|{line}|{lead.check}"
        merged.append(
            MergedFinding(
                id=hashlib.sha256(key.encode()).hexdigest()[:12],
                title=lead.title,
                vuln_class=lead.vuln_class,
                file=file,
                line=line,
                contract=contract,
                function=func,
                severity=sev,
                tools=tools,
                evidence=[f"[{m.tool}:{m.check}] {m.evidence}".strip() for m in g],
                exploit_backed=exploit,
                score=score(sev, len(tools), exploit, cfg),
                members=g,
            )
        )
    merged.sort(key=lambda m: (-m.score, m.file or "", m.line or 0))
    return merged
