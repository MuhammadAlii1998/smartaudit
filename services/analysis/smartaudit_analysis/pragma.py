"""Pick a solc version from the `pragma solidity` lines of all submitted files.

Supports the forms seen in practice: exact (`0.8.19`, `=0.8.19`), caret (`^0.8.0`),
tilde (`~0.8.0`), comparators (`>=0.7.0 <0.9.0`), partial versions (`0.8`) and `||` alternatives.
The newest available version that satisfies every file wins.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

Version = tuple[int, int, int]

_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_TERM_RE = re.compile(r"(\^|~|>=|<=|>|<|=)?\s*v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?")


class PragmaError(ValueError):
    pass


def parse_version(text: str) -> Version:
    parts = [int(p) for p in text.strip().split(".")]
    while len(parts) < 3:
        parts.append(0)
    return parts[0], parts[1], parts[2]


def _term_to_predicate(op: str, major: int, minor: int | None, patch: int | None):
    """Return a predicate for one comparator term."""
    lo = (major, minor or 0, patch or 0)
    if op == "^":
        # ^0.8.3 -> >=0.8.3 <0.9.0 ; ^1.2.3 -> <2.0.0 ; ^0.0.3 -> <0.0.4
        if major > 0:
            hi = (major + 1, 0, 0)
        elif (minor or 0) > 0 or patch is None:
            hi = (0, (minor or 0) + 1, 0)
        else:
            hi = (0, 0, (patch or 0) + 1)
        return lambda v: lo <= v < hi
    if op == "~":
        hi = (major, (minor or 0) + 1, 0) if minor is not None else (major + 1, 0, 0)
        return lambda v: lo <= v < hi
    if op == ">=":
        return lambda v: v >= lo
    if op == ">":
        if patch is None:  # >0.8 means >=0.9.0
            hi = (major, (minor or 0) + 1, 0) if minor is not None else (major + 1, 0, 0)
            return lambda v: v >= hi
        return lambda v: v > lo
    if op == "<=":
        if patch is None:
            hi = (major, (minor or 0) + 1, 0) if minor is not None else (major + 1, 0, 0)
            return lambda v: v < hi
        return lambda v: v <= lo
    if op == "<":
        return lambda v: v < lo
    # exact or partial version: 0.8 means any 0.8.x
    if patch is None:
        hi = (major, (minor or 0) + 1, 0) if minor is not None else (major + 1, 0, 0)
        return lambda v: lo <= v < hi
    return lambda v: v == lo


def _range_predicate(expr: str):
    alternatives = []
    for alt in expr.split("||"):
        alt = alt.strip()
        if not alt:
            continue
        preds = []
        pos = 0
        while pos < len(alt):
            if alt[pos].isspace():
                pos += 1
                continue
            m = _TERM_RE.match(alt, pos)
            if not m:
                raise PragmaError(f"cannot parse pragma term in {expr!r}")
            op, major, minor, patch = m.group(1) or "", m.group(2), m.group(3), m.group(4)
            to_int = lambda x: None if x in (None, "x", "*") else int(x)  # noqa: E731
            preds.append(_term_to_predicate(op, int(major), to_int(minor), to_int(patch)))
            pos = m.end()
        if not preds:
            raise PragmaError(f"empty pragma range in {expr!r}")
        alternatives.append(preds)
    if not alternatives:
        raise PragmaError(f"empty pragma {expr!r}")
    return lambda v: any(all(p(v) for p in preds) for preds in alternatives)


def pragmas_in(source: str) -> list[str]:
    return [m.group(1).strip() for m in _PRAGMA_RE.finditer(_COMMENT_RE.sub("", source))]


def select_solc_version(sources: Iterable[str], available: Iterable[str]) -> str:
    """Pick the newest available solc version satisfying every pragma in every source."""
    sources, available = list(sources), list(available)
    versions = sorted((parse_version(v) for v in available), reverse=True)
    preds = [_range_predicate(p) for s in sources for p in pragmas_in(s)]
    for v in versions:
        if all(p(v) for p in preds):
            return ".".join(map(str, v))
    wanted = sorted({p for s in sources for p in pragmas_in(s)})
    raise PragmaError(
        f"no installed solc version satisfies {wanted}; available: {', '.join(available)}"
    )
