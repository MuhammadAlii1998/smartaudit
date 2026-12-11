"""Compile the submitted files with the solc version chosen from their pragmas."""

from __future__ import annotations

import json
from pathlib import Path

from .config import tools_config
from .pragma import PragmaError, select_solc_version
from .runners import limits_for
from .sandbox import Sandbox
from .schema import CompileResult, SourceFile

INPUT_REL = "_sa/solc-input.json"


def standard_json(files: list[SourceFile]) -> dict:
    return {
        "language": "Solidity",
        "sources": {f.path: {"content": f.content} for f in files},
        "settings": {
            "optimizer": {"enabled": False},
            "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}},
        },
    }


def choose_version(files: list[SourceFile], available: list[str] | None = None) -> str:
    return select_solc_version([f.content for f in files], available or tools_config()["solc_versions"])


def parse_solc_output(stdout: str, version: str) -> CompileResult:
    start = stdout.find("{")
    if start < 0:
        return CompileResult(ok=False, solc_version=version, errors=[stdout.strip()[:4000] or "solc gave no output"])
    data = json.loads(stdout[start:])
    errors, warnings = [], []
    for e in data.get("errors", []):
        msg = (e.get("formattedMessage") or e.get("message") or "").strip()
        (errors if e.get("severity") == "error" else warnings).append(msg)
    abis: dict[str, list] = {}
    deployable: list[str] = []
    for path, contracts in (data.get("contracts") or {}).items():
        for name, out in contracts.items():
            abis[f"{path}:{name}"] = out.get("abi", [])
            if (out.get("evm", {}).get("bytecode", {}) or {}).get("object"):
                deployable.append(f"{path}:{name}")
    return CompileResult(
        ok=not errors and bool(abis),
        solc_version=version,
        errors=errors,
        warnings=warnings,
        contracts=sorted(abis),
        deployable=sorted(deployable),
        abis=abis,
    )


def compile_in(sb: Sandbox, ws: Path, files: list[SourceFile]) -> CompileResult:
    """`ws` must already hold INPUT_REL (see compile_inputs())."""
    try:
        version = choose_version(files, sb.solc_versions())
    except PragmaError as e:
        return CompileResult(ok=False, solc_version=None, errors=[str(e)])
    if not sb.available("solc"):
        return CompileResult(ok=False, solc_version=version, errors=["solc is not installed in this sandbox."])
    argv = ["solc", "--standard-json", sb.path(INPUT_REL)]
    r = sb.run("solc", argv, ws, limits_for("solc"), env={"SOLC_VERSION": version})
    if r.timed_out:
        return CompileResult(ok=False, solc_version=version, errors=["solc timed out"])
    if not r.stdout.strip():
        return CompileResult(ok=False, solc_version=version, errors=[r.stderr.strip()[:4000] or "solc gave no output"])
    try:
        return parse_solc_output(r.stdout, version)
    except json.JSONDecodeError:
        return CompileResult(ok=False, solc_version=version, errors=[(r.stdout + r.stderr).strip()[:4000]])


def compile_inputs(files: list[SourceFile]) -> dict[str, str]:
    return {INPUT_REL: json.dumps(standard_json(files))}
