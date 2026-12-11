import { describe, expect, it } from "vitest";
import { buildPackage, scanPackage, type KnowledgePackage } from "../src/consent";
import type { Finding, MergedFinding, Report } from "../src/types";

const CANARY = "CANARYsecretVaultX9";
const member = (o: Partial<Finding>): Finding => ({
  title: `Reentrancy in ${CANARY}.withdraw`,
  vuln_class: "reentrancy",
  file: `${CANARY}.sol`,
  line: 12,
  contract: CANARY,
  function: "withdrawAll",
  severity: 4,
  evidence: `${CANARY}.withdraw() sends ETH to msg.sender before balances[msg.sender] = 0; // 0x1111111111111111111111111111111111111111`,
  tool: "slither",
  check: "reentrancy-eth",
  exploit_backed: false,
  ...o,
});
const merged = (o: Partial<MergedFinding>): MergedFinding => ({
  id: "f1",
  title: `Reentrancy in ${CANARY}`,
  vuln_class: "reentrancy",
  file: `${CANARY}.sol`,
  line: 12,
  contract: CANARY,
  function: "withdrawAll",
  severity: 4,
  tools: ["mythril", "slither"],
  evidence: [`${CANARY} code here`],
  exploit_backed: true,
  score: 0.9,
  members: [member({}), member({ tool: "mythril", check: "SWC-107", exploit_backed: true })],
  ...o,
});
const report = (m: MergedFinding[]): Report => ({ compile: { ok: true, solc_version: "0.8.39", errors: [], warnings: [], contracts: [], deployable: [] }, tools: {}, merged: m });

describe("buildPackage", () => {
  const before = report([merged({}), merged({ id: "f2", vuln_class: "other", severity: 1, members: [] })]);
  const after = report([]);
  const pkg = buildPackage(before, after, new Set(["f1"]), "web", "0.1.0", new Date("2026-12-11"));

  it("contains only abstract fields, and passes the scanner", () => {
    expect(pkg.items).toEqual([
      {
        vuln_class: "reentrancy",
        code_shape: "external-call-before-state-write",
        detected_by: ["mythril", "slither"],
        evidence: ["exploit_trace", "tool_agreement", "user_confirmed"],
        fix_type: "checks-effects-interactions",
        rerun_outcome: "fixed",
        severity: 4,
      },
    ]);
    expect(pkg.created_week).toBe("2026-W50");
    expect(scanPackage(pkg)).toEqual({ ok: true, problems: [] });
  });

  it("never carries contract text, names, paths or evidence", () => {
    const text = JSON.stringify(pkg);
    for (const leak of [CANARY, "withdrawAll", "msg.sender", "0x1111", ".sol", "balances"]) expect(text).not.toContain(leak);
  });

  it("marks findings as not re-run when there is no after report", () => {
    expect(buildPackage(before, null, new Set(), "desktop").items[0]).toMatchObject({ rerun_outcome: "not_rerun", fix_type: "none" });
  });
});

describe("scanPackage rejects planted content", () => {
  const good = (): KnowledgePackage => buildPackage(report([merged({})]), null, new Set(), "web");
  const planted: [string, (p: KnowledgePackage & Record<string, unknown>) => void][] = [
    ["extra top-level field with code", (p) => (p.notes = "function withdraw() { msg.sender.call(); }")],
    ["extra item field", (p) => ((p.items[0] as unknown as Record<string, unknown>).source = "contract X {}")],
    ["source text in an enum field", (p) => ((p.items[0] as unknown as Record<string, unknown>).code_shape = "pragma solidity ^0.8.0; contract X {}")],
    ["comment", (p) => ((p.items[0] as unknown as Record<string, unknown>).fix_type = "// TODO fix")],
    ["identifier (canary)", (p) => ((p.items[0] as unknown as Record<string, unknown>).vuln_class = CANARY)],
    ["address", (p) => (p.app_version = "0x1111111111111111111111111111111111111111")],
    ["chat text", (p) => ((p.items[0] as unknown as Record<string, unknown>).evidence = ["the user said the vault holds 2M"])],
    ["encoded blob", (p) => (p.created_week = "Y29udHJhY3QgVmF1bHQgeyBmdW5jdGlvbiB3aXRoZHJhdygpIHt9IH0=")],
    ["url", (p) => ((p as Record<string, unknown>).app = "https://evil.example/x")],
    ["too many items", (p) => (p.items = Array.from({ length: 51 }, () => p.items[0]))],
    ["bad severity", (p) => ((p.items[0] as unknown as Record<string, unknown>).severity = 9)],
    ["duplicate tools", (p) => ((p.items[0] as unknown as Record<string, unknown>).detected_by = ["slither", "slither"])],
    ["key named like code", (p) => ((p.items[0] as unknown as Record<string, unknown>)["balances[msg.sender]"] = 1)],
  ];
  for (const [name, plant] of planted) {
    it(name, () => {
      const p = good() as KnowledgePackage & Record<string, unknown>;
      plant(p);
      const r = scanPackage(p);
      expect(r.ok).toBe(false);
      expect(r.problems.length).toBeGreaterThan(0);
    });
  }
});
