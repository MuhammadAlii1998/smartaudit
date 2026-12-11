import type { VulnClass } from "./types";

/**
 * Knowledge-base cases the assistant can cite as [KB-...]. The built-in cases come from the
 * project's research findings; the shared knowledge index published with each model version
 * (see ml/publish) adds aggregated, consented patterns in the same shape.
 * No case contains contract source text.
 */
export interface KnowledgeCase {
  id: string;
  vuln_class: VulnClass;
  pattern: string;
  detected_by: string[];
  missed_by: string[];
  fix_type: string;
  fix: string;
  swc?: string;
  source: "research" | "shared";
}

export const BUILTIN_CASES: KnowledgeCase[] = [
  {
    id: "KB-RE-01",
    vuln_class: "reentrancy",
    pattern: "external call that sends ETH happens before the balance or flag it depends on is updated",
    detected_by: ["slither:reentrancy-eth", "mythril:SWC-107", "echidna:invariant"],
    missed_by: [],
    fix_type: "checks-effects-interactions",
    fix: "Update state before the external call; add a nonReentrant lock when several functions share state.",
    swc: "SWC-107",
    source: "research",
  },
  {
    id: "KB-RE-02",
    vuln_class: "reentrancy",
    pattern: "cross-contract or read-only reentrancy: another contract or a view function reads state that is mid-update during a callback",
    detected_by: ["echidna:invariant"],
    missed_by: ["slither (in the team's benchmark)"],
    fix_type: "lock-shared-state",
    fix: "Finish all state changes before calling out, and guard view functions other protocols rely on with the same lock.",
    swc: "SWC-107",
    source: "research",
  },
  {
    id: "KB-OF-01",
    vuln_class: "integer_overflow",
    pattern: "arithmetic inside an unchecked block on user-controlled amounts (Solidity 0.8 checks disabled)",
    detected_by: ["mythril:SWC-101", "echidna:invariant"],
    missed_by: ["slither"],
    fix_type: "remove-unchecked-or-validate",
    fix: "Remove the unchecked block, or check the bound (require(balance >= amount)) before the unchecked arithmetic.",
    swc: "SWC-101",
    source: "research",
  },
  {
    id: "KB-AC-01",
    vuln_class: "access_control",
    pattern: "state-changing administrative function (owner change, withdrawal, selfdestruct) without a caller check",
    detected_by: ["slither:suicidal/arbitrary-send-eth", "mythril:SWC-105/106", "echidna:invariant"],
    missed_by: [],
    fix_type: "add-access-modifier",
    fix: "Add an onlyOwner (or role) modifier; never authorise with tx.origin; prefer a two-step ownership transfer.",
    swc: "SWC-105",
    source: "research",
  },
  {
    id: "KB-AC-02",
    vuln_class: "access_control",
    pattern: "authorisation through tx.origin",
    detected_by: ["slither:tx-origin", "mythril:SWC-115"],
    missed_by: [],
    fix_type: "use-msg-sender",
    fix: "Compare msg.sender, not tx.origin, with the authorised address.",
    swc: "SWC-115",
    source: "research",
  },
  {
    id: "KB-FR-01",
    vuln_class: "front_running",
    pattern: "first caller wins a reward or a role, and the winning input is visible in the mempool",
    detected_by: ["mythril:SWC-114 (sometimes)", "echidna:order-dependence"],
    missed_by: ["slither"],
    fix_type: "commit-reveal-or-designated-party",
    fix: "Use commit-reveal, bind the action to a designated address, or add a deadline and minimum-output check.",
    swc: "SWC-114",
    source: "research",
  },
  {
    id: "KB-DOS-01",
    vuln_class: "denial_of_service",
    pattern: "push payment to an address that can revert (previous leader refund, payout loop)",
    detected_by: ["slither:calls-loop", "mythril:SWC-113", "echidna:invariant"],
    missed_by: [],
    fix_type: "pull-payments",
    fix: "Record what each address is owed and let it withdraw (pull), instead of sending in the same transaction.",
    swc: "SWC-113",
    source: "research",
  },
  {
    id: "KB-DOS-02",
    vuln_class: "denial_of_service",
    pattern: "loop over an array that anyone can grow",
    detected_by: ["slither:costly-loop/calls-loop", "mythril:SWC-128"],
    missed_by: [],
    fix_type: "bounded-iteration",
    fix: "Bound the array, paginate the loop, or switch to pull payments.",
    swc: "SWC-128",
    source: "research",
  },
];

let shared: KnowledgeCase[] = [];

export function setSharedCases(cases: KnowledgeCase[]) {
  shared = cases.filter((c) => c.id.startsWith("KB-") && c.source === "shared");
}

export function allCases(): KnowledgeCase[] {
  return [...BUILTIN_CASES, ...shared];
}

export function searchKnowledge(query: string, vulnClass?: VulnClass, limit = 3): KnowledgeCase[] {
  const words = query.toLowerCase().split(/\W+/).filter((w) => w.length > 2);
  return allCases()
    .map((c) => {
      const hay = `${c.pattern} ${c.fix} ${c.fix_type} ${c.detected_by.join(" ")} ${c.swc ?? ""}`.toLowerCase();
      let s = words.reduce((acc, w) => acc + (hay.includes(w) ? 1 : 0), 0);
      if (vulnClass && c.vuln_class === vulnClass) s += 3;
      return { c, s };
    })
    .filter((x) => x.s > 0)
    .sort((a, b) => b.s - a.s)
    .slice(0, limit)
    .map((x) => x.c);
}
