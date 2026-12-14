"""The common finding format shared by every tool, the merged report and the UI."""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class VulnClass(str, Enum):
    REENTRANCY = "reentrancy"
    INTEGER_OVERFLOW = "integer_overflow"
    ACCESS_CONTROL = "access_control"
    FRONT_RUNNING = "front_running"
    DENIAL_OF_SERVICE = "denial_of_service"
    OTHER = "other"


ToolName = Literal["slither", "mythril", "echidna"]
ToolStatus = Literal["queued", "running", "ok", "timeout", "error", "unavailable", "skipped"]


class SourceFile(BaseModel):
    """A contract file submitted by the user. `path` is relative, e.g. `src/Vault.sol`."""

    path: str
    content: str


class Finding(BaseModel):
    """One finding from one tool, in the common schema."""

    title: str
    vuln_class: VulnClass
    file: str | None = None
    line: int | None = None
    contract: str | None = None
    function: str | None = None
    severity: int = Field(ge=1, le=4)
    evidence: str = ""
    tool: ToolName
    check: str = Field(description="The tool's own id for the rule, e.g. reentrancy-eth or SWC-107")
    exploit_backed: bool = Field(
        default=False, description="True when backed by an exploit trace or a failed invariant"
    )


class ToolResult(BaseModel):
    tool: ToolName
    status: ToolStatus
    duration_s: float = 0.0
    version: str | None = None
    command: list[str] = Field(default_factory=list)
    raw_output: str = ""
    message: str = ""
    findings: list[Finding] = Field(default_factory=list)


class MergedFinding(BaseModel):
    id: str
    title: str
    vuln_class: VulnClass
    file: str | None
    line: int | None
    contract: str | None
    function: str | None
    severity: int
    tools: list[ToolName]
    evidence: list[str]
    exploit_backed: bool
    score: float
    members: list[Finding]


class CompileResult(BaseModel):
    ok: bool
    solc_version: str | None
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    contracts: list[str] = Field(default_factory=list)
    deployable: list[str] = Field(default_factory=list)
    abis: dict[str, list] = Field(default_factory=dict)


class Report(BaseModel):
    compile: CompileResult
    tools: dict[str, ToolResult]
    merged: list[MergedFinding]
