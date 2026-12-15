// Mirrors services/analysis/smartaudit_analysis/schema.py

export type VulnClass =
  | "reentrancy"
  | "integer_overflow"
  | "access_control"
  | "front_running"
  | "denial_of_service"
  | "other";

export type ToolName = "slither" | "mythril" | "echidna";
export type ToolStatus = "queued" | "running" | "ok" | "timeout" | "error" | "unavailable" | "skipped";

export const TOOLS: ToolName[] = ["slither", "mythril", "echidna"];

/** quick: Mythril and Echidna with smaller limits (config/tools.json "quick"); full: the configured limits. */
export type Depth = "quick" | "full";

export const CLASS_LABEL: Record<VulnClass, string> = {
  reentrancy: "Reentrancy",
  integer_overflow: "Integer overflow/underflow",
  access_control: "Access control",
  front_running: "Front-running",
  denial_of_service: "Denial of service",
  other: "Other",
};

export interface SourceFile {
  path: string;
  content: string;
}

export interface Finding {
  title: string;
  vuln_class: VulnClass;
  file: string | null;
  line: number | null;
  contract: string | null;
  function: string | null;
  severity: number;
  evidence: string;
  tool: ToolName;
  check: string;
  exploit_backed: boolean;
}

export interface ToolResult {
  tool: ToolName;
  status: ToolStatus;
  duration_s: number;
  version?: string | null;
  command: string[];
  raw_output: string;
  message: string;
  findings: Finding[];
}

export interface MergedFinding {
  id: string;
  title: string;
  vuln_class: VulnClass;
  file: string | null;
  line: number | null;
  contract: string | null;
  function: string | null;
  severity: number;
  tools: ToolName[];
  evidence: string[];
  exploit_backed: boolean;
  score: number;
  members: Finding[];
}

export interface CompileResult {
  ok: boolean;
  solc_version: string | null;
  errors: string[];
  warnings: string[];
  contracts: string[];
  deployable: string[];
}

export interface Report {
  compile: CompileResult;
  tools: Partial<Record<ToolName, ToolResult>>;
  merged: MergedFinding[];
}

export interface AuditState {
  id: string;
  status: "queued" | "running" | "done" | "error";
  position: number;
  tools: Partial<Record<ToolName, ToolResult>>;
  /** While tools run: the merged ranking of the tools finished so far (empty once `report` is set). */
  merged?: MergedFinding[];
  report: Report | null;
  error: string | null;
}
