"""Compile, then run Slither, Mythril and Echidna as three independent sandboxes, then merge and rank."""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor

from . import runners
from .compile import compile_in, compile_inputs
from .config import DEPTHS, tools_config
from .echidna_templates import HARNESS_NAME, HARNESS_REL, build_harness
from .merge import merge_findings
from .pragma import parse_version
from .runners import ECHIDNA_CONFIG_REL, echidna_argv, echidna_config_yaml, limits_for, parse_echidna
from .sandbox import DockerSandbox, LocalSandbox, Sandbox, workspace
from .schema import CompileResult, Finding, Report, SourceFile, ToolResult, VulnClass

ALL_TOOLS = ("slither", "mythril", "echidna")
_IMPORT_RE = re.compile(r'import\s+(?:[^;]*?\s+from\s+)?["\']([^"\']+)["\']')
_USER_HARNESS_RE = re.compile(r"function\s+echidna_\w+\s*\(")
_CONTRACT_RE = re.compile(r"^\s*contract\s+(\w+)", re.M)

Update = Callable[[str, ToolResult], None]

_CLASS_HINTS = [
    (re.compile(r"reentr", re.I), VulnClass.REENTRANCY),
    (re.compile(r"overflow|underflow|supply|wrap", re.I), VulnClass.INTEGER_OVERFLOW),
    (re.compile(r"owner|admin|access|auth|role", re.I), VulnClass.ACCESS_CONTROL),
    (re.compile(r"front|order|race", re.I), VulnClass.FRONT_RUNNING),
    (re.compile(r"dos|denial|block|stuck|frozen", re.I), VulnClass.DENIAL_OF_SERVICE),
]


def _guess_class(prop: str) -> VulnClass:
    """A user-written property only says an invariant broke; guess the class from its name, else 'other'."""
    return next((vc for rx, vc in _CLASS_HINTS if rx.search(prop)), VulnClass.OTHER)


class InputError(ValueError):
    pass


def validate(files: list[SourceFile]) -> None:
    q = tools_config()["queue"]
    if not files:
        raise InputError("Submit at least one .sol file.")
    if len(files) > q["max_files"]:
        raise InputError(f"At most {q['max_files']} files per audit.")
    total = sum(len(f.content.encode()) for f in files)
    if total > q["max_upload_bytes"]:
        raise InputError(f"The files are larger than {q['max_upload_bytes'] // 1024} KiB in total.")
    seen = set()
    for f in files:
        p = f.path
        if not p.endswith(".sol"):
            raise InputError(f"{p}: only .sol files are accepted.")
        if p.startswith("/") or ".." in p.split("/") or p.startswith("_sa/") or p.startswith("__SmartAudit"):
            raise InputError(f"{p}: invalid path.")
        if not re.fullmatch(r"[A-Za-z0-9_./@-]+", p):
            raise InputError(f"{p}: use letters, digits, '.', '_', '-', '@' and '/' in file names.")
        if p in seen:
            raise InputError(f"{p}: duplicate file.")
        seen.add(p)


def root_files(files: list[SourceFile]) -> list[str]:
    """Files no other submitted file imports: the entry points each tool is run on."""
    imported = set()
    paths = {f.path for f in files}
    for f in files:
        base = os.path.dirname(f.path)
        for imp in _IMPORT_RE.findall(f.content):
            imported.add(os.path.normpath(os.path.join(base, imp)) if imp.startswith(".") else imp)
    roots = [p for p in sorted(paths) if p not in imported]
    return roots or sorted(paths)


_SANDBOX: Sandbox | None = None


def default_sandbox() -> Sandbox:
    """SMARTAUDIT_SANDBOX: docker (the web server), local, or auto (desktop: Docker when the
    tool images are present, local tools otherwise)."""
    global _SANDBOX
    if _SANDBOX is not None:
        return _SANDBOX
    kind = os.environ.get("SMARTAUDIT_SANDBOX", "local")
    cfg = tools_config()
    docker = DockerSandbox({k: v["image"] for k, v in cfg["tools"].items()})
    if kind == "docker" or (kind == "auto" and docker.available("slither")):
        _SANDBOX = docker
        return docker
    extra = [p for p in os.environ.get("SMARTAUDIT_TOOL_PATH", "").split(os.pathsep) if p]
    _SANDBOX = LocalSandbox(binaries={"mythril": "myth"}, extra_path=extra)
    return _SANDBOX


def _skip(tool: str, why: str) -> ToolResult:
    return ToolResult(tool=tool, status="skipped", message=why)


def _run_slither(sb: Sandbox, files: list[SourceFile], version: str) -> ToolResult:
    results = []
    with workspace(files) as ws:
        for root in root_files(files):
            results.append(runners.run_slither(sb, ws, root, version))
    return _combine("slither", results)


def _run_mythril(sb: Sandbox, files: list[SourceFile], comp: CompileResult, depth: str = "full") -> ToolResult:
    sources = {f.path: f.content for f in files}
    results = []
    with workspace(files) as ws:
        for root in root_files(files):
            n = sum(1 for c in comp.deployable if c.rsplit(":", 1)[0] == root) or 1
            r = runners.run_mythril(sb, ws, root, comp.solc_version or "", sources, n, depth)
            for f in r.findings:
                if f.file is None:
                    f.file = root
            results.append(r)
    return _combine("mythril", results)


def _run_echidna(sb: Sandbox, files: list[SourceFile], comp: CompileResult, depth: str = "full") -> ToolResult:
    if not sb.available("echidna"):
        return ToolResult(tool="echidna", status="unavailable", message="Echidna is not installed in this sandbox.")
    version = comp.solc_version or ""
    user_harness = [f for f in files if _USER_HARNESS_RE.search(f.content)]
    extra = {ECHIDNA_CONFIG_REL: echidna_config_yaml(depth=depth)}
    if user_harness:
        # The user wrote their own harness: run it as given, on each contract that has properties.
        f = user_harness[0]
        names = [n for n in _CONTRACT_RE.findall(f.content)
                 if re.search(rf"contract\s+{n}\b[^{{]*{{(?:(?!\ncontract\s).)*function\s+echidna_", f.content, re.S)]  # fmt: skip
        contract = names[-1] if names else _CONTRACT_RE.findall(f.content)[-1]
        props = re.findall(r"function\s+(echidna_\w+)\s*\(", f.content)
        properties = {p: (_guess_class(p), None, None) for p in props}
        target_rel, note = f.path, f"Ran the harness you supplied ({f.path}:{contract})."
    else:
        if parse_version(version) < (0, 8, 0):
            return _skip("echidna", "The harness templates need Solidity 0.8 or later; write a harness for older code.")
        deployable = {k: v for k, v in comp.abis.items() if k in comp.deployable}
        h = build_harness(deployable, pragma=version)
        if not h or not h.properties:
            tried = "\n".join(f"- {t}" for t in (h.tried if h else []))
            return _skip("echidna", "No harness template matched this contract, so Echidna did not run. "
                                    "Templates tried:\n" + tried)  # fmt: skip
        extra[HARNESS_REL] = h.source
        target_rel, contract, properties = HARNESS_REL, HARNESS_NAME, h.properties
        note = "Generated a harness with the properties: " + ", ".join(h.properties)
    with workspace(files, extra) as ws:
        argv = echidna_argv(sb, target_rel, contract)
        r = sb.run("echidna", argv, ws, limits_for("echidna", depth), env={"SOLC_VERSION": version})
    status, msg = runners._status_from(r)
    result = ToolResult(
        tool="echidna", status=status, duration_s=r.duration_s, command=argv,
        raw_output=runners._raw(r), message=(msg + " " + note).strip(),
    )  # fmt: skip
    if status != "ok":
        return result
    try:
        target_file = files[0].path if len(files) == 1 else None
        findings, err = parse_echidna(r.stdout, properties, HARNESS_REL, target_file)
    except ValueError as e:
        findings, err = [], f"Could not parse Echidna JSON: {e}"
    if err:
        result.status, result.message = "error", f"{err} {note}"
    result.findings = findings
    if not result.findings and result.status == "ok" and "harness" not in result.message:
        result.message = note
    return result


def _combine(tool: str, results: list[ToolResult]) -> ToolResult:
    if len(results) == 1:
        return results[0]
    order = ["error", "timeout", "unavailable", "ok", "skipped"]
    status = min((r.status for r in results), key=lambda s: order.index(s) if s in order else 99)
    seen, findings = set(), []
    for r in results:
        for f in r.findings:
            key = (f.check, f.file, f.line, f.function)
            if key not in seen:
                seen.add(key)
                findings.append(f)
    return ToolResult(
        tool=tool, status=status, duration_s=round(sum(r.duration_s for r in results), 2),
        command=results[0].command if results else [],
        raw_output="\n\n".join(r.raw_output for r in results)[-runners.MAX_RAW:],
        message=" ".join(filter(None, (r.message for r in results))), findings=findings,
    )  # fmt: skip


def compile_only(files: list[SourceFile], sb: Sandbox | None = None) -> CompileResult:
    validate(files)
    sb = sb or default_sandbox()
    with workspace(files, compile_inputs(files)) as ws:
        return compile_in(sb, ws, files)


def analyse(
    files: list[SourceFile],
    sb: Sandbox | None = None,
    tools: Iterable[str] = ALL_TOOLS,
    on_update: Update | None = None,
    parallel: bool = True,
    depth: str = "full",
) -> Report:
    """`depth`: "full" (the configured limits) or "quick" (smaller Mythril and Echidna limits)."""
    validate(files)
    if depth not in DEPTHS:
        raise InputError(f"Unknown audit depth {depth!r}; use quick or full.")
    sb = sb or default_sandbox()
    tools = [t for t in ALL_TOOLS if t in set(tools)]
    comp = compile_only(files, sb)
    results: dict[str, ToolResult] = {}
    if not comp.ok:
        for t in tools:
            results[t] = _skip(t, "The contract did not compile, so the tool did not run.")
            if on_update:
                on_update(t, results[t])
        return Report(compile=comp, tools=results, merged=[])

    jobs = {
        "slither": lambda: _run_slither(sb, files, comp.solc_version),
        "mythril": lambda: _run_mythril(sb, files, comp, depth),
        "echidna": lambda: _run_echidna(sb, files, comp, depth),
    }

    def go(t: str) -> ToolResult:
        if on_update:
            on_update(t, ToolResult(tool=t, status="running"))
        try:
            r = jobs[t]()
        except Exception as e:  # a crash in one sandbox must not take down the others
            r = ToolResult(tool=t, status="error", message=f"Internal error: {type(e).__name__}: {e}")
        if on_update:
            on_update(t, r)
        return r

    if parallel:
        with ThreadPoolExecutor(max_workers=len(tools) or 1) as ex:
            for t, r in zip(tools, ex.map(go, tools)):
                results[t] = r
    else:
        for t in tools:
            results[t] = go(t)

    all_findings: list[Finding] = [f for r in results.values() for f in r.findings]
    return Report(compile=comp, tools=results, merged=merge_findings(all_findings))
