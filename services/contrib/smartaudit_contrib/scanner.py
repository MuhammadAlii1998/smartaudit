"""The authoritative knowledge-package scanner. Mirrors packages/ui/src/consent.ts.

A package is accepted only if every field is in the allow-list and every value is drawn from a
fixed vocabulary. On top of that schema check, every string (keys included) is searched for
anything code-like: comments, Solidity keywords, code punctuation, camelCase identifiers,
Ethereum addresses, encoded blobs and URLs. Either check alone rejects the package.
"""

from __future__ import annotations

import json
import re
from typing import Any

SCHEMA = "smartaudit.knowledge/1"
CLASSES = {"reentrancy", "integer_overflow", "access_control", "front_running", "denial_of_service"}
CODE_SHAPES = {
    "external-call-before-state-write", "cross-function-shared-state", "unchecked-arithmetic",
    "missing-caller-check", "tx-origin-auth", "unprotected-selfdestruct", "arbitrary-ether-send",
    "first-caller-wins", "transaction-order-dependence", "push-payment-in-loop",
    "push-payment-to-previous", "unbounded-loop", "other",
}  # fmt: skip
FIX_TYPES = {
    "checks-effects-interactions", "reentrancy-lock", "remove-unchecked-or-validate",
    "add-access-modifier", "use-msg-sender", "commit-reveal-or-designated-party", "pull-payments",
    "bounded-iteration", "other", "none",
}  # fmt: skip
EVIDENCE = {"exploit_trace", "failed_invariant", "tool_agreement", "user_confirmed", "none"}
OUTCOMES = {"fixed", "still_present", "new_issue", "not_rerun"}
TOOLS = {"slither", "mythril", "echidna"}
TOP_KEYS = {"schema", "package_id", "created_week", "app", "app_version", "items"}
ITEM_KEYS = {"vuln_class", "code_shape", "detected_by", "evidence", "fix_type", "rerun_outcome", "severity"}
MAX_BYTES = 8192
MAX_ITEMS = 50

FORBIDDEN = [
    (re.compile(r"0x[0-9a-fA-F]{40}"), "an Ethereum address"),
    (re.compile(r"//|/\*|\*/"), "a code comment"),
    (re.compile(r"\b(pragma|contract|function|modifier|mapping|require|msg\.sender|emit|returns?)\b"), "Solidity code"),
    (re.compile(r"[{};]"), "code punctuation"),
    (re.compile(r"[a-z]+[A-Z][a-zA-Z]+"), "an identifier"),
    (re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"), "an encoded blob"),
    (re.compile(r"https?://"), "a URL"),
]
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _strings(v: Any, out: list[str]) -> None:
    if isinstance(v, str):
        out.append(v)
    elif isinstance(v, list):
        for x in v:
            _strings(x, out)
    elif isinstance(v, dict):
        for k, x in v.items():
            out.append(str(k))
            _strings(x, out)


def _enum_list(v: Any, allowed: set[str]) -> bool:
    return (
        isinstance(v, list) and 0 < len(v) <= len(allowed) and len(set(v)) == len(v)
        and all(isinstance(x, str) and x in allowed for x in v)
    )  # fmt: skip


def scan(pkg: Any) -> list[str]:
    """Return the list of problems; an empty list means the package may be accepted."""
    problems: list[str] = []
    if len(json.dumps(pkg)) > MAX_BYTES:
        problems.append("The package is larger than 8 KiB.")
    if not isinstance(pkg, dict):
        return ["Not an object."]
    for k in pkg:
        if k not in TOP_KEYS:
            problems.append(f'Field "{k}" is not allowed.')
    if pkg.get("schema") != SCHEMA:
        problems.append("Unknown schema.")
    if not isinstance(pkg.get("package_id"), str) or not UUID_RE.match(pkg["package_id"]):
        problems.append("package_id must be a UUID.")
    if not isinstance(pkg.get("created_week"), str) or not re.fullmatch(r"\d{4}-W\d{2}", pkg["created_week"]):
        problems.append("created_week must look like 2026-W50.")
    if pkg.get("app") not in ("web", "desktop"):
        problems.append("app must be web or desktop.")
    if not isinstance(pkg.get("app_version"), str) or not re.fullmatch(r"\d+\.\d+\.\d+", pkg["app_version"]):
        problems.append("app_version must be x.y.z.")
    items = pkg.get("items")
    if not isinstance(items, list) or not 0 < len(items) <= MAX_ITEMS:
        problems.append(f"items must hold 1 to {MAX_ITEMS} entries.")
        items = items if isinstance(items, list) else []
    for i, it in enumerate(items):
        if not isinstance(it, dict):
            problems.append(f"Item {i} is not an object.")
            continue
        for k in it:
            if k not in ITEM_KEYS:
                problems.append(f'Item {i}: field "{k}" is not allowed.')
        if it.get("vuln_class") not in CLASSES:
            problems.append(f"Item {i}: bad vuln_class.")
        if it.get("code_shape") not in CODE_SHAPES:
            problems.append(f"Item {i}: bad code_shape.")
        if it.get("fix_type") not in FIX_TYPES:
            problems.append(f"Item {i}: bad fix_type.")
        if it.get("rerun_outcome") not in OUTCOMES:
            problems.append(f"Item {i}: bad rerun_outcome.")
        sev = it.get("severity")
        if not (isinstance(sev, int) and not isinstance(sev, bool) and 1 <= sev <= 4):
            problems.append(f"Item {i}: bad severity.")
        if not _enum_list(it.get("detected_by"), TOOLS):
            problems.append(f"Item {i}: bad detected_by.")
        if not _enum_list(it.get("evidence"), EVIDENCE):
            problems.append(f"Item {i}: bad evidence.")
    strings: list[str] = []
    _strings(pkg, strings)
    for s in strings:
        if s == pkg.get("package_id"):
            continue
        for rx, what in FORBIDDEN:
            if rx.search(s):
                problems.append(f'Contains {what}: "{s[:40]}".')
    return list(dict.fromkeys(problems))


def evidence_backed(item: dict) -> bool:
    """Learning rule 4: only items backed by a tool trace, a failed invariant or the user's confirmation."""
    return bool(set(item.get("evidence", [])) & {"exploit_trace", "failed_invariant", "user_confirmed"})
