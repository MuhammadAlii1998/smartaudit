/**
 * Knowledge packages: what a user may choose to share after an audit.
 *
 * A package holds only allow-listed, enumerated fields. There is no free-text field at all:
 * the "abstract code shape" is chosen from a fixed vocabulary by mapping the tools' rule ids,
 * never derived from the code text. The scanner here mirrors the authoritative scanner in
 * services/contrib/smartaudit_contrib/scanner.py; both must reject the same packages.
 */
import { compareFindings } from "./compare";
import type { MergedFinding, Report, VulnClass } from "./types";

export const PACKAGE_SCHEMA = "smartaudit.knowledge/1";

export const CODE_SHAPES = [
  "external-call-before-state-write",
  "cross-function-shared-state",
  "unchecked-arithmetic",
  "missing-caller-check",
  "tx-origin-auth",
  "unprotected-selfdestruct",
  "arbitrary-ether-send",
  "first-caller-wins",
  "transaction-order-dependence",
  "push-payment-in-loop",
  "push-payment-to-previous",
  "unbounded-loop",
  "other",
] as const;
export type CodeShape = (typeof CODE_SHAPES)[number];

export const FIX_TYPES = [
  "checks-effects-interactions",
  "reentrancy-lock",
  "remove-unchecked-or-validate",
  "add-access-modifier",
  "use-msg-sender",
  "commit-reveal-or-designated-party",
  "pull-payments",
  "bounded-iteration",
  "other",
  "none",
] as const;
export type FixType = (typeof FIX_TYPES)[number];

export const EVIDENCE = ["exploit_trace", "failed_invariant", "tool_agreement", "user_confirmed", "none"] as const;
export const OUTCOMES = ["fixed", "still_present", "new_issue", "not_rerun"] as const;
export const CLASSES: VulnClass[] = ["reentrancy", "integer_overflow", "access_control", "front_running", "denial_of_service"];
export const TOOL_NAMES = ["slither", "mythril", "echidna"] as const;

export interface PackageItem {
  vuln_class: VulnClass;
  code_shape: CodeShape;
  detected_by: (typeof TOOL_NAMES)[number][];
  evidence: (typeof EVIDENCE)[number][];
  fix_type: FixType;
  rerun_outcome: (typeof OUTCOMES)[number];
  severity: number;
}

export interface KnowledgePackage {
  schema: typeof PACKAGE_SCHEMA;
  package_id: string;
  created_week: string;
  app: "web" | "desktop";
  app_version: string;
  items: PackageItem[];
}

const SHAPE_BY_RULE: Record<string, CodeShape> = {
  "reentrancy-eth": "external-call-before-state-write",
  "reentrancy-no-eth": "external-call-before-state-write",
  "reentrancy-benign": "external-call-before-state-write",
  "SWC-107": "external-call-before-state-write",
  "SWC-101": "unchecked-arithmetic",
  "tx-origin": "tx-origin-auth",
  "SWC-115": "tx-origin-auth",
  suicidal: "unprotected-selfdestruct",
  "SWC-106": "unprotected-selfdestruct",
  "arbitrary-send-eth": "arbitrary-ether-send",
  "SWC-105": "arbitrary-ether-send",
  "SWC-114": "transaction-order-dependence",
  "calls-loop": "push-payment-in-loop",
  "costly-loop": "unbounded-loop",
  "SWC-113": "push-payment-to-previous",
  "SWC-128": "unbounded-loop",
};

const SHAPE_BY_CLASS: Record<VulnClass, CodeShape> = {
  reentrancy: "external-call-before-state-write",
  integer_overflow: "unchecked-arithmetic",
  access_control: "missing-caller-check",
  front_running: "first-caller-wins",
  denial_of_service: "push-payment-in-loop",
  other: "other",
};

const FIX_BY_SHAPE: Record<CodeShape, FixType> = {
  "external-call-before-state-write": "checks-effects-interactions",
  "cross-function-shared-state": "reentrancy-lock",
  "unchecked-arithmetic": "remove-unchecked-or-validate",
  "missing-caller-check": "add-access-modifier",
  "tx-origin-auth": "use-msg-sender",
  "unprotected-selfdestruct": "add-access-modifier",
  "arbitrary-ether-send": "add-access-modifier",
  "first-caller-wins": "commit-reveal-or-designated-party",
  "transaction-order-dependence": "commit-reveal-or-designated-party",
  "push-payment-in-loop": "pull-payments",
  "push-payment-to-previous": "pull-payments",
  "unbounded-loop": "bounded-iteration",
  other: "other",
};

export function codeShape(f: MergedFinding): CodeShape {
  for (const m of f.members) {
    const s = SHAPE_BY_RULE[m.check];
    if (s) return s;
  }
  return SHAPE_BY_CLASS[f.vuln_class];
}

function isoWeek(d: Date): string {
  const t = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()));
  const day = t.getUTCDay() || 7;
  t.setUTCDate(t.getUTCDate() + 4 - day);
  const y = t.getUTCFullYear();
  const w = Math.ceil(((t.getTime() - Date.UTC(y, 0, 1)) / 86400000 + 1) / 7);
  return `${y}-W${String(w).padStart(2, "0")}`;
}

/**
 * Build the package from the before (and optional after) reports. Only findings in the five
 * classes with severity >= 2 are included; `confirmed` holds ids of findings the user marked real.
 */
export function buildPackage(
  before: Report,
  after: Report | null,
  confirmed: Set<string>,
  app: "web" | "desktop",
  appVersion = "0.1.0",
  now = new Date(),
): KnowledgePackage {
  const cmp = after ? compareFindings(before.merged, after.merged) : null;
  const fixedIds = new Set(cmp?.fixed.map((f) => f.id) ?? []);
  const items: PackageItem[] = before.merged
    .filter((f) => f.severity >= 2 && CLASSES.includes(f.vuln_class))
    .map((f) => {
      const evidence: PackageItem["evidence"] = [];
      if (f.members.some((m) => m.tool === "mythril" && m.exploit_backed)) evidence.push("exploit_trace");
      if (f.members.some((m) => m.tool === "echidna" && m.exploit_backed)) evidence.push("failed_invariant");
      if (f.tools.length >= 2) evidence.push("tool_agreement");
      if (confirmed.has(f.id)) evidence.push("user_confirmed");
      if (!evidence.length) evidence.push("none");
      const shape = codeShape(f);
      const outcome: PackageItem["rerun_outcome"] = !after ? "not_rerun" : fixedIds.has(f.id) ? "fixed" : "still_present";
      return {
        vuln_class: f.vuln_class,
        code_shape: shape,
        detected_by: [...f.tools].sort() as PackageItem["detected_by"],
        evidence,
        fix_type: outcome === "fixed" ? FIX_BY_SHAPE[shape] : "none",
        rerun_outcome: outcome,
        severity: f.severity,
      };
    });
  // New issues introduced by a fix are useful negative examples.
  for (const f of cmp?.introduced ?? []) {
    if (!CLASSES.includes(f.vuln_class)) continue;
    items.push({
      vuln_class: f.vuln_class,
      code_shape: codeShape(f),
      detected_by: [...f.tools].sort() as PackageItem["detected_by"],
      evidence: f.exploit_backed ? ["exploit_trace"] : ["none"],
      fix_type: "none",
      rerun_outcome: "new_issue",
      severity: f.severity,
    });
  }
  return {
    schema: PACKAGE_SCHEMA,
    package_id: crypto.randomUUID(),
    created_week: isoWeek(now),
    app,
    app_version: appVersion,
    items: items.slice(0, 50),
  };
}

// --------------------------------------------------------------------------- scanner

const TOP_KEYS = ["schema", "package_id", "created_week", "app", "app_version", "items"];
const ITEM_KEYS = ["vuln_class", "code_shape", "detected_by", "evidence", "fix_type", "rerun_outcome", "severity"];
const FORBIDDEN: [RegExp, string][] = [
  [/0x[0-9a-fA-F]{40}/, "an Ethereum address"],
  [/\/\/|\/\*|\*\//, "a code comment"],
  [/\b(pragma|contract|function|modifier|mapping|require|msg\.sender|emit|returns?)\b/, "Solidity code"],
  [/[{};]/, "code punctuation"],
  [/[a-z]+[A-Z][a-zA-Z]+/, "an identifier"],
  [/[A-Za-z0-9+/]{40,}={0,2}/, "an encoded blob"],
  [/https?:\/\//, "a URL"],
];

export interface ScanResult {
  ok: boolean;
  problems: string[];
}

export function scanPackage(pkg: unknown): ScanResult {
  const problems: string[] = [];
  const text = JSON.stringify(pkg);
  if (text.length > 8192) problems.push("The package is larger than 8 KiB.");
  if (!pkg || typeof pkg !== "object" || Array.isArray(pkg)) return { ok: false, problems: ["Not an object."] };
  const p = pkg as Record<string, unknown>;
  for (const k of Object.keys(p)) if (!TOP_KEYS.includes(k)) problems.push(`Field "${k}" is not allowed.`);
  if (p.schema !== PACKAGE_SCHEMA) problems.push("Unknown schema.");
  if (typeof p.package_id !== "string" || !/^[0-9a-f-]{36}$/.test(p.package_id)) problems.push("package_id must be a UUID.");
  if (typeof p.created_week !== "string" || !/^\d{4}-W\d{2}$/.test(p.created_week)) problems.push("created_week must look like 2026-W50.");
  if (p.app !== "web" && p.app !== "desktop") problems.push("app must be web or desktop.");
  if (typeof p.app_version !== "string" || !/^\d+\.\d+\.\d+$/.test(p.app_version)) problems.push("app_version must be x.y.z.");
  if (!Array.isArray(p.items) || p.items.length === 0 || p.items.length > 50) problems.push("items must hold 1 to 50 entries.");
  for (const [i, raw] of (Array.isArray(p.items) ? p.items : []).entries()) {
    if (!raw || typeof raw !== "object") {
      problems.push(`Item ${i} is not an object.`);
      continue;
    }
    const it = raw as Record<string, unknown>;
    for (const k of Object.keys(it)) if (!ITEM_KEYS.includes(k)) problems.push(`Item ${i}: field "${k}" is not allowed.`);
    if (!CLASSES.includes(it.vuln_class as VulnClass)) problems.push(`Item ${i}: bad vuln_class.`);
    if (!CODE_SHAPES.includes(it.code_shape as CodeShape)) problems.push(`Item ${i}: bad code_shape.`);
    if (!FIX_TYPES.includes(it.fix_type as FixType)) problems.push(`Item ${i}: bad fix_type.`);
    if (!OUTCOMES.includes(it.rerun_outcome as (typeof OUTCOMES)[number])) problems.push(`Item ${i}: bad rerun_outcome.`);
    if (!Number.isInteger(it.severity) || (it.severity as number) < 1 || (it.severity as number) > 4) problems.push(`Item ${i}: bad severity.`);
    const list = (v: unknown, allowed: readonly string[], name: string) => {
      if (!Array.isArray(v) || v.length === 0 || v.length > allowed.length || !v.every((x) => allowed.includes(x as string)) || new Set(v).size !== v.length)
        problems.push(`Item ${i}: bad ${name}.`);
    };
    list(it.detected_by, TOOL_NAMES, "detected_by");
    list(it.evidence, EVIDENCE, "evidence");
  }
  // Defence in depth: even an allowed field must not carry anything code-like.
  const strings: string[] = [];
  const walk = (v: unknown) => {
    if (typeof v === "string") strings.push(v);
    else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === "object") Object.entries(v).forEach(([k, x]) => (strings.push(k), walk(x)));
  };
  walk(pkg);
  for (const s of strings) {
    if (s === p.package_id) continue;
    for (const [rx, what] of FORBIDDEN) if (rx.test(s)) problems.push(`Contains ${what}: "${s.slice(0, 40)}".`);
  }
  return { ok: problems.length === 0, problems: [...new Set(problems)] };
}
