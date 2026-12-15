"""Build each tool's command, run it in a sandbox, and parse its output into the common schema."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .classify import (
    CLASS_LABEL,
    MYTHRIL_SEVERITY,
    SLITHER_IMPACT_SEVERITY,
    mythril_class,
    slither_class,
)
from .config import tool_settings, tools_config
from .sandbox import ExecResult, Limits, Sandbox
from .schema import Finding, ToolResult, VulnClass

MAX_RAW = 200_000  # characters of raw output kept for the UI


def limits_for(tool: str, depth: str = "full") -> Limits:
    cfg = tools_config()
    t = tool_settings(tool, depth)
    return Limits(
        timeout_s=t["timeout_s"],
        memory=t["memory"],
        cpus=t["cpus"],
        pids=cfg["sandbox"]["pids_limit"],
        tmpfs_size=cfg["sandbox"]["tmpfs_size"],
    )


def rel_from(path: str | None, mount: str, ws: Path | None = None) -> str | None:
    """Turn a tool's path (absolute inside the sandbox, or relative to its cwd) into the user's path."""
    if not path:
        return None
    for prefix in filter(None, [str(ws) if ws else None, mount]):
        prefix = prefix.rstrip("/") + "/"
        idx = path.find(prefix)
        if idx >= 0:
            return path[idx + len(prefix):]
    return path.split("/work/", 1)[-1].lstrip("./")


def _raw(r: ExecResult) -> str:
    text = r.stdout + ("\n--- stderr ---\n" + r.stderr if r.stderr.strip() else "")
    return text[-MAX_RAW:]


def _status_from(r: ExecResult) -> tuple[str, str]:
    if r.timed_out:
        return "timeout", "The tool hit its time limit and was stopped."
    if r.oom_killed:
        return "error", "The tool hit its memory limit and was stopped."
    return "ok", ""


# --------------------------------------------------------------------------- Slither


def slither_argv(sb: Sandbox, target_rel: str, out_json: str = "-") -> list[str]:
    return ["slither", sb.path(target_rel), "--json", out_json, "--disable-color"]


def _slither_file(sm: dict, mount: str, ws: Path | None) -> str | None:
    absolute, relative = sm.get("filename_absolute"), sm.get("filename_relative")
    for prefix in filter(None, [str(ws) if ws else None, mount]):
        prefix = prefix.rstrip("/") + "/"
        if absolute and prefix in absolute:
            return absolute.split(prefix, 1)[1]
    if relative:
        parts = [p for p in relative.split("/") if p not in ("..", ".")]
        if parts and parts[0] == mount.strip("/"):
            parts = parts[1:]
        return "/".join(parts)
    return absolute


def _slither_scope(el: dict | None) -> tuple[str | None, str | None]:
    """Walk an element's parent chain to the enclosing function and contract."""
    contract = function = None
    depth = 0
    while el and depth < 6:
        t = el.get("type")
        if t == "function" and function is None:
            function = el.get("name")
        elif t == "contract":
            contract = el.get("name")
            break
        el = (el.get("type_specific_fields") or {}).get("parent")
        depth += 1
    return contract, function


def parse_slither(stdout: str, mount: str, ws: Path | None = None) -> tuple[list[Finding], str | None]:
    start = stdout.find("{")
    if start < 0:
        return [], "Slither produced no JSON output."
    data = json.loads(stdout[start:])
    if not data.get("success"):
        return [], data.get("error") or "Slither reported failure."
    findings = []
    for det in data.get("results", {}).get("detectors", []):
        elements = det.get("elements", [])
        func = next((e for e in elements if e.get("type") == "function"), None)
        node = next((e for e in elements if e.get("type") == "node"), None)
        anchor = node or func or (elements[0] if elements else None)
        contract, function = _slither_scope(func or anchor)
        sm = (anchor or {}).get("source_mapping", {}) or {}
        lines = sm.get("lines") or []
        check = det.get("check", "unknown")
        vc = slither_class(check)
        findings.append(
            Finding(
                title=f"{CLASS_LABEL[vc]}: {check}" if vc != VulnClass.OTHER else check,
                vuln_class=vc,
                file=_slither_file(sm, mount, ws),
                line=lines[0] if lines else None,
                contract=contract,
                function=function,
                severity=SLITHER_IMPACT_SEVERITY.get(det.get("impact"), 1),
                evidence=(det.get("description") or "").strip()[:2000],
                tool="slither",
                check=check,
                exploit_backed=False,
            )
        )
    return findings, None


def run_slither(sb: Sandbox, ws: Path, target_rel: str, solc_version: str) -> ToolResult:
    if not sb.available("slither"):
        return ToolResult(tool="slither", status="unavailable", message="Slither is not installed in this sandbox.")
    argv = slither_argv(sb, target_rel)
    r = sb.run("slither", argv, ws, limits_for("slither"), env={"SOLC_VERSION": solc_version})
    status, msg = _status_from(r)
    result = ToolResult(tool="slither", status=status, duration_s=r.duration_s, command=argv, raw_output=_raw(r), message=msg)
    if status != "ok":
        return result
    try:
        findings, err = parse_slither(r.stdout, sb.mount, ws)
    except json.JSONDecodeError as e:
        findings, err = [], f"Could not parse Slither JSON: {e}"
    if err:
        result.status, result.message = "error", err
    result.findings = findings
    return result


# --------------------------------------------------------------------------- Mythril


def mythril_execution_timeout(n_contracts: int, depth: str = "full") -> int:
    """Mythril's execution timeout applies to each contract in the file, while the sandbox's
    wall-clock limit covers the whole run; split 80% of the latter between the contracts."""
    t = tool_settings("mythril", depth)
    share = int(t["timeout_s"] * 0.8 / max(1, n_contracts))
    return max(15, min(t["execution_timeout_s"], share))


def mythril_argv(sb: Sandbox, target_rel: str, n_contracts: int = 1, depth: str = "full") -> list[str]:
    t = tool_settings("mythril", depth)
    # `-o json` (v1) reports contract, function, line and the exploit transaction sequence.
    # `jsonv2` was tried first: its locations are bytecode addresses, unusable for lines.
    return [
        "myth", "analyze", sb.path(target_rel),
        "-o", "json",
        "--execution-timeout", str(mythril_execution_timeout(n_contracts, depth)),
        "--max-depth", str(t["max_depth"]),
    ]  # fmt: skip


def parse_mythril(stdout: str, mount: str, ws: Path | None = None) -> tuple[list[Finding], str | None]:
    start = stdout.find("{")
    if start < 0:
        return [], "Mythril produced no JSON output."
    data = json.loads(stdout[start:])
    if not data.get("success", True) or data.get("error"):
        return [], str(data.get("error") or "Mythril reported failure.")
    findings = []
    for issue in data.get("issues", []):
        swc = str(issue.get("swc-id", "")).replace("SWC-", "")
        vc = mythril_class(swc)
        title = issue.get("title") or "Mythril issue"
        func = (issue.get("function") or "").split("(")[0] or None
        tx = issue.get("tx_sequence") or {}
        steps = tx.get("steps") if isinstance(tx, dict) else None
        seq = ""
        if steps:
            seq = "\nExploit transaction sequence: " + "; ".join(
                f"{s.get('name') or s.get('input', '')[:10]}(value={s.get('value', '0x0')})" for s in steps
            )[:1500]
        code = issue.get("code")
        findings.append(
            Finding(
                title=f"{CLASS_LABEL[vc]}: {title}" if vc != VulnClass.OTHER else title,
                vuln_class=vc,
                file=rel_from(issue.get("filename"), mount, ws),
                line=issue.get("lineno"),
                contract=issue.get("contract"),
                function=func,
                severity=MYTHRIL_SEVERITY.get(issue.get("severity"), 2),
                evidence=((issue.get("description") or "").strip() + (f"\nCode: {code}" if code else "") + seq)[:3000],
                tool="mythril",
                check=f"SWC-{swc}" if swc else "mythril",
                exploit_backed=bool(steps),
            )
        )
    return findings, None


def resolve_offsets(findings: list[Finding], sources: dict[str, str]) -> None:
    """Fill a missing contract/function from the source, for findings that carry only a line."""
    for f in findings:
        if f.line is None or f.file not in sources or (f.contract and f.function):
            continue
        contract, function = enclosing(sources[f.file], f.line)
        f.contract = f.contract or contract
        f.function = f.function or function


_DECL_RE = re.compile(r"^\s*(?:abstract\s+)?(contract|library|interface)\s+(\w+)|^\s*(function)\s+(\w+)|^\s*(receive|fallback|constructor)\s*\(", re.M)


def enclosing(source: str, line: int) -> tuple[str | None, str | None]:
    """Best-effort: the contract and function whose declaration most recently precedes `line`."""
    contract = function = None
    for m in _DECL_RE.finditer(source):
        decl_line = source.count("\n", 0, m.start()) + 1
        if decl_line > line:
            break
        if m.group(2):
            contract, function = m.group(2), None
        elif m.group(4):
            function = m.group(4)
        elif m.group(5):
            function = m.group(5)
    return contract, function


def run_mythril(
    sb: Sandbox, ws: Path, target_rel: str, solc_version: str, sources: dict[str, str], n_contracts: int = 1,
    depth: str = "full",
) -> ToolResult:
    if not sb.available("mythril"):
        return ToolResult(tool="mythril", status="unavailable", message="Mythril is not installed in this sandbox.")
    argv = mythril_argv(sb, target_rel, n_contracts, depth)
    r = sb.run("mythril", argv, ws, limits_for("mythril", depth), env={"SOLC_VERSION": solc_version})
    status, msg = _status_from(r)
    result = ToolResult(tool="mythril", status=status, duration_s=r.duration_s, command=argv, raw_output=_raw(r), message=msg)
    if status != "ok":
        return result
    try:
        findings, err = parse_mythril(r.stdout, sb.mount, ws)
        resolve_offsets(findings, sources)
    except (json.JSONDecodeError, KeyError, TypeError, AttributeError) as e:
        findings, err = [], f"Could not parse Mythril JSON: {e}"
    if err:
        result.status, result.message = "error", err
    result.findings = findings
    return result


# --------------------------------------------------------------------------- Echidna


def echidna_config_yaml(seed: int = 1, depth: str = "full") -> str:
    t = tool_settings("echidna", depth)
    return "\n".join([
        f"testLimit: {t['test_limit']}",
        f"seqLen: {t['seq_len']}",
        "testMode: property",
        "balanceContract: 100000000000000000000",
        "deployer: '0x30000'",
        "sender: ['0x10000', '0x20000']",
        "corpusDir: null",
        "coverage: false",
        f"seed: {seed}",
        "format: text",
        "quiet: false",
        "",
    ])  # fmt: skip


ECHIDNA_CONFIG_REL = "_sa/echidna.yaml"


def echidna_argv(sb: Sandbox, target_rel: str, contract: str) -> list[str]:
    return [
        "echidna", sb.path(target_rel),
        "--contract", contract,
        "--config", sb.path(ECHIDNA_CONFIG_REL),
        "--format", "json",
        "--disable-slither",
    ]  # fmt: skip


_FALSIFIED_RE = re.compile(r"Test (\w+) falsified!\s*\n\s*Call sequence:\s*\n((?:[^\n]+\n)+?)(?:\n|\Z)")
_PASSED_RE = re.compile(r"^(echidna_\w+):\s*(passing|passed)", re.M)


def parse_echidna(
    stdout: str, properties: dict[str, tuple], harness_file: str | None, target_file: str | None
) -> tuple[list[Finding], str | None]:
    """Read falsified properties from Echidna's log.

    Echidna 2.3.1's `--format json` names every test "name" and leaves `contract` empty, so the
    property cannot be identified from the JSON. Its worker log names each falsified property and
    prints the call sequence, which is what we parse. `properties` maps property name to
    (VulnClass, contract, function).
    """
    from .echidna_templates import SEVERITY

    if "falsified!" not in stdout and '"tests"' not in stdout and "Test limit reached" not in stdout:
        return [], "Echidna produced no test results."
    seen: dict[str, str] = {}
    for m in _FALSIFIED_RE.finditer(stdout):
        name, seq = m.group(1), m.group(2)
        calls = [re.sub(r"\s+(Time delay|Block delay|from:).*$", "", ln.strip()) for ln in seq.splitlines() if ln.strip()]
        calls = [c.split(".", 1)[-1] for c in calls]
        # keep the shortest sequence reported for a property (workers report independently)
        if name not in seen or len(calls) < len(seen[name].split("; ")):
            seen[name] = "; ".join(calls)
    findings = []
    for name, seq in seen.items():
        vc, contract, function = properties.get(name, (VulnClass.OTHER, None, None))
        findings.append(
            Finding(
                title=f"{CLASS_LABEL[vc]}: invariant {name} broken",
                vuln_class=vc,
                file=target_file,
                line=None,
                contract=contract,
                function=function,
                severity=SEVERITY.get(vc, 3),
                evidence=f"Echidna falsified {name} with the call sequence: {seq[:1500] or '(empty)'}",
                tool="echidna",
                check=name,
                exploit_backed=True,
            )
        )
    return findings, None
