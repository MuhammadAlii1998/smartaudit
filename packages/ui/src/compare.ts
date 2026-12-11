import { diffLines } from "diff";
import type { MergedFinding, SourceFile } from "./types";

export interface DiffLine {
  kind: "add" | "del" | "same";
  text: string;
  oldNo: number | null;
  newNo: number | null;
}

/** Line diff of one file, numbered on both sides, for the diff view. */
export function lineDiff(before: string, after: string): DiffLine[] {
  const out: DiffLine[] = [];
  let o = 1;
  let n = 1;
  for (const part of diffLines(before, after)) {
    const lines = part.value.replace(/\n$/, "").split("\n");
    for (const text of lines) {
      if (part.added) out.push({ kind: "add", text, oldNo: null, newNo: n++ });
      else if (part.removed) out.push({ kind: "del", text, oldNo: o++, newNo: null });
      else out.push({ kind: "same", text, oldNo: o++, newNo: n++ });
    }
  }
  return out;
}

export function diffStats(d: DiffLine[]) {
  return { added: d.filter((l) => l.kind === "add").length, removed: d.filter((l) => l.kind === "del").length };
}

/** A finding's identity across the before and after runs: lines move when code changes, so they are not used. */
export function findingKey(f: Pick<MergedFinding, "vuln_class" | "contract" | "function" | "title">): string {
  return [f.vuln_class, f.contract ?? "", f.function ?? "", f.vuln_class === "other" ? f.title : ""].join("|");
}

export interface Comparison {
  fixed: MergedFinding[];
  remaining: MergedFinding[];
  introduced: MergedFinding[];
}

export function compareFindings(before: MergedFinding[], after: MergedFinding[], minSeverity = 2): Comparison {
  const keep = (f: MergedFinding) => f.severity >= minSeverity;
  const b = before.filter(keep);
  const a = after.filter(keep);
  const afterKeys = new Set(a.map(findingKey));
  const beforeKeys = new Set(b.map(findingKey));
  return {
    fixed: b.filter((f) => !afterKeys.has(findingKey(f))),
    remaining: a.filter((f) => beforeKeys.has(findingKey(f))),
    introduced: a.filter((f) => !beforeKeys.has(findingKey(f))),
  };
}

/** Replace the files the model rewrote, keep the others. */
export function applyFix(files: SourceFile[], updated: SourceFile[]): SourceFile[] {
  const byPath = new Map(updated.map((f) => [f.path, f.content]));
  return files.map((f) => (byPath.has(f.path) ? { path: f.path, content: byPath.get(f.path)! } : f));
}
