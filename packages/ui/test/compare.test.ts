import { describe, expect, it } from "vitest";
import { applyFix, compareFindings, diffStats, lineDiff } from "../src/compare";
import { searchKnowledge } from "../src/knowledge";
import type { MergedFinding } from "../src/types";

const mf = (o: Partial<MergedFinding>): MergedFinding => ({
  id: Math.random().toString(36),
  title: "t",
  vuln_class: "reentrancy",
  file: "V.sol",
  line: 10,
  contract: "V",
  function: "withdraw",
  severity: 4,
  tools: ["slither"],
  evidence: [],
  exploit_backed: false,
  score: 0.5,
  members: [],
  ...o,
});

describe("lineDiff", () => {
  it("numbers both sides", () => {
    const d = lineDiff("a\nb\nc\n", "a\nB\nc\n");
    expect(d.map((l) => l.kind)).toEqual(["same", "del", "add", "same"]);
    expect(d[1]).toMatchObject({ oldNo: 2, newNo: null });
    expect(d[2]).toMatchObject({ oldNo: null, newNo: 2 });
    expect(diffStats(d)).toEqual({ added: 1, removed: 1 });
  });
});

describe("compareFindings", () => {
  it("matches findings by class, contract and function, ignoring moved lines", () => {
    const before = [mf({ line: 10 }), mf({ vuln_class: "access_control", function: "setOwner" })];
    const after = [mf({ line: 14 }), mf({ vuln_class: "denial_of_service", function: "refund" })];
    const c = compareFindings(before, after);
    expect(c.remaining.map((f) => f.vuln_class)).toEqual(["reentrancy"]);
    expect(c.fixed.map((f) => f.vuln_class)).toEqual(["access_control"]);
    expect(c.introduced.map((f) => f.vuln_class)).toEqual(["denial_of_service"]);
  });
  it("ignores informational findings", () => {
    const c = compareFindings([mf({ severity: 1, vuln_class: "other", title: "naming" })], []);
    expect(c.fixed).toEqual([]);
  });
});

describe("applyFix", () => {
  it("replaces only the rewritten files", () => {
    const out = applyFix([{ path: "A.sol", content: "a" }, { path: "B.sol", content: "b" }], [{ path: "B.sol", content: "B2" }]);
    expect(out).toEqual([{ path: "A.sol", content: "a" }, { path: "B.sol", content: "B2" }]);
  });
});

describe("knowledge search", () => {
  it("prefers the requested class", () => {
    expect(searchKnowledge("unchecked arithmetic", "integer_overflow")[0].id).toBe("KB-OF-01");
    expect(searchKnowledge("tx.origin", "access_control").map((k) => k.id)).toContain("KB-AC-02");
  });
  it("records the research finding that Slither misses unchecked overflow", () => {
    const k = searchKnowledge("unchecked", "integer_overflow")[0];
    expect(k.missed_by).toContain("slither");
  });
});
