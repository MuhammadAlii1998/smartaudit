import { compareFindings, diffStats, lineDiff } from "../compare";
import type { CompileResult, Report, SourceFile } from "../types";
import { CLASS_LABEL } from "../types";
import { severityLabel } from "./Results";

export function DiffView({ before, after }: { before: SourceFile[]; after: SourceFile[] }) {
  return (
    <div className="diff" data-testid="diff-view">
      {after.map((f) => {
        const old = before.find((b) => b.path === f.path)?.content ?? "";
        if (old === f.content) return null;
        const d = lineDiff(old, f.content);
        const s = diffStats(d);
        return (
          <figure key={f.path}>
            <figcaption>
              {f.path}: <span className="add">+{s.added}</span> <span className="del">−{s.removed}</span>
            </figcaption>
            <div className="table-scroll">
            <table className="diff-table">
              <tbody>
                {d.map((l, i) => (
                  <tr key={i} className={l.kind}>
                    <td className="ln">{l.oldNo ?? ""}</td>
                    <td className="ln">{l.newNo ?? ""}</td>
                    <td className="mark" aria-hidden>
                      {l.kind === "add" ? "+" : l.kind === "del" ? "−" : " "}
                    </td>
                    <td>
                      <span className="sr-only">{l.kind === "add" ? "added: " : l.kind === "del" ? "removed: " : ""}</span>
                      <code>{l.text}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          </figure>
        );
      })}
    </div>
  );
}

export function Comparison({ before, after }: { before: Report; after: Report }) {
  const c = compareFindings(before.merged, after.merged);
  const item = (m: (typeof c.fixed)[number]) => (
    <li key={m.id}>
      <span className="sev">{severityLabel(m.severity)}</span> {CLASS_LABEL[m.vuln_class]} in {m.contract}
      {m.function ? `.${m.function}` : ""} ({m.tools.join(", ")})
    </li>
  );
  const status = (r: Report) =>
    (["slither", "mythril", "echidna"] as const).map((t) => `${t}: ${r.tools[t]?.status ?? "not run"}`).join(" · ");
  return (
    <div className="comparison" data-testid="comparison">
      <p className="muted">Before: {status(before)}<br />After: {status(after)}</p>
      <div className="cols">
        <section>
          <h4>Fixed ({c.fixed.length})</h4>
          <ul>{c.fixed.map(item)}</ul>
        </section>
        <section>
          <h4>Still present ({c.remaining.length})</h4>
          <ul>{c.remaining.map(item)}</ul>
        </section>
        <section>
          <h4>New ({c.introduced.length})</h4>
          <ul>{c.introduced.map(item)}</ul>
        </section>
      </div>
    </div>
  );
}

interface FixPanelProps {
  original: SourceFile[];
  proposal: SourceFile[] | null;
  compile: CompileResult | null;
  attempt: number;
  before: Report | null;
  after: Report | null;
  rerunning: boolean;
  onRerun(): void;
  onAccept(): void;
}

export function FixPanel({ original, proposal, compile, attempt, before, after, rerunning, onRerun, onAccept }: FixPanelProps) {
  if (!proposal) return <p className="muted">Ask the assistant to fix a finding. Its proposed contract appears here as a diff.</p>;
  return (
    <div className="fix-panel">
      <p>
        Proposal, attempt {attempt} of 3:{" "}
        {compile?.ok ? <span className="badge status-ok">compiles (solc {compile.solc_version})</span> : <span className="badge status-error">does not compile</span>}
      </p>
      {compile && !compile.ok && <pre className="error">{compile.errors.join("\n")}</pre>}
      <DiffView before={original} after={proposal} />
      <div className="row">
        <button type="button" className="primary" disabled={!compile?.ok || rerunning} onClick={onRerun}>
          {rerunning ? "Re-running the three tools…" : "Re-run the three tools on this version"}
        </button>
        {after && (
          <button type="button" onClick={onAccept}>
            Use this version as the new baseline
          </button>
        )}
      </div>
      {before && after && <Comparison before={before} after={after} />}
    </div>
  );
}
