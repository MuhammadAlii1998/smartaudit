import { useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import type { MergedFinding, Report, ToolName, ToolResult } from "../types";
import { CLASS_LABEL, TOOLS } from "../types";

const STATUS_TEXT: Record<string, string> = {
  queued: "Waiting in the queue",
  running: "Running…",
  ok: "Finished",
  timeout: "Stopped at the time limit",
  error: "Failed",
  unavailable: "Not available here",
  skipped: "Did not run",
};

export function severityLabel(s: number) {
  return ["", "Info", "Low", "Medium", "High"][s] ?? String(s);
}

export function Tabs({ tabs, label }: { tabs: { id: string; title: ReactNode; body: ReactNode }[]; label: string }) {
  const [active, setActive] = useState(tabs[0]?.id);
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  function onKey(e: KeyboardEvent, i: number) {
    const n = tabs.length;
    const next = e.key === "ArrowRight" ? (i + 1) % n : e.key === "ArrowLeft" ? (i - 1 + n) % n : e.key === "Home" ? 0 : e.key === "End" ? n - 1 : -1;
    if (next < 0) return;
    e.preventDefault();
    setActive(tabs[next].id);
    refs.current[tabs[next].id]?.focus();
  }
  return (
    <div className="tabs">
      <div role="tablist" aria-label={label}>
        {tabs.map((t, i) => (
          <button
            key={t.id}
            ref={(el) => {
              refs.current[t.id] = el;
            }}
            role="tab"
            id={`tab-${t.id}`}
            aria-selected={active === t.id}
            aria-controls={`panel-${t.id}`}
            tabIndex={active === t.id ? 0 : -1}
            onClick={() => setActive(t.id)}
            onKeyDown={(e) => onKey(e, i)}
          >
            {t.title}
          </button>
        ))}
      </div>
      {tabs.map((t) => (
        <div key={t.id} role="tabpanel" id={`panel-${t.id}`} aria-labelledby={`tab-${t.id}`} hidden={active !== t.id} tabIndex={0}>
          {active === t.id && t.body}
        </div>
      ))}
    </div>
  );
}

function StatusBadge({ status }: { status: string }) {
  return <span className={`badge status-${status}`}>{STATUS_TEXT[status] ?? status}</span>;
}

export function ToolTab({ tool, result }: { tool: ToolName; result?: ToolResult }) {
  if (!result) return <p className="muted">Not requested.</p>;
  const shown = result.findings.filter((f) => f.severity >= 2);
  const info = result.findings.length - shown.length;
  return (
    <div className="tool-tab" data-testid={`tool-${tool}`}>
      <p>
        <StatusBadge status={result.status} /> {result.duration_s ? <span className="muted">{result.duration_s.toFixed(1)} s</span> : null}
      </p>
      {result.message && <p className="message">{result.message}</p>}
      {result.status === "ok" && (
        <>
          <h3>Parsed findings ({shown.length}{info ? `, plus ${info} informational` : ""})</h3>
          {shown.length === 0 ? (
            <p className="muted">No findings of low severity or above.</p>
          ) : (
            <ul className="findings">
              {shown.map((f, i) => (
                <li key={i} className={`sev-${f.severity}`}>
                  <span className="sev">{severityLabel(f.severity)}</span> <strong>{f.title}</strong>
                  <div className="where">
                    {f.file}
                    {f.line ? `:${f.line}` : ""} {f.contract && `· ${f.contract}${f.function ? "." + f.function : ""}`} · rule {f.check}
                    {f.exploit_backed && <span className="badge evidence">exploit-backed</span>}
                  </div>
                  <details>
                    <summary>Evidence</summary>
                    <pre>{f.evidence}</pre>
                  </details>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      {result.raw_output && (
        <details className="raw">
          <summary>Raw output</summary>
          <pre>{result.raw_output}</pre>
        </details>
      )}
    </div>
  );
}

export function MergedReport({
  merged,
  showInfo,
  pending = [],
  aiAgrees,
}: {
  merged: MergedFinding[];
  showInfo?: boolean;
  /** Tools still running: the ranking is provisional until they finish. */
  pending?: ToolName[];
  /** Merged finding ids that the AI review also reported. */
  aiAgrees?: Set<string>;
}) {
  const [all, setAll] = useState(!!showInfo);
  const rows = merged.filter((m) => all || m.severity >= 2);
  return (
    <div className="merged" data-testid="merged-report">
      {pending.length > 0 && (
        <p className="provisional" role="status" data-testid="provisional">
          Ranking so far. {pending.map((t) => t[0].toUpperCase() + t.slice(1)).join(" and ")} {pending.length > 1 ? "are" : "is"} still running; findings
          and scores update when {pending.length > 1 ? "they finish" : "it finishes"}.
        </p>
      )}
      <p className="muted">
        Ranked by S = 0.4·severity/4 + 0.3·tools/3 + 0.3·(exploit trace or failed invariant). Duplicates across tools are merged.
      </p>
      <label className="toggle">
        <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> Show informational findings
      </label>
      {rows.length === 0 ? (
        <p>No findings to show.</p>
      ) : (
        <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th scope="col">#</th>
              <th scope="col">Score</th>
              <th scope="col">Finding</th>
              <th scope="col">Where</th>
              <th scope="col">Tools</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((m) => {
              const n = merged.indexOf(m) + 1;
              return (
                <tr key={m.id} className={`sev-${m.severity}`}>
                  <td>F{n}</td>
                  <td>{m.score.toFixed(2)}</td>
                  <td>
                    <span className="sev">{severityLabel(m.severity)}</span> {CLASS_LABEL[m.vuln_class]}
                    <div className="muted">{m.title}</div>
                    {m.exploit_backed && <span className="badge evidence">exploit-backed</span>}
                    {aiAgrees?.has(m.id) && <span className="badge ai">AI review agrees</span>}
                  </td>
                  <td>
                    {m.contract}
                    {m.function ? `.${m.function}` : ""}
                    {m.line ? ` (line ${m.line})` : ""}
                  </td>
                  <td>{m.tools.join(", ")}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
      )}
    </div>
  );
}

export function ResultsView({
  report,
  live,
  liveMerged = [],
  requested = TOOLS,
  aiAgrees,
  extra,
}: {
  report: Report | null;
  live: Partial<Record<ToolName, ToolResult>>;
  /** The server's ranking of the tools finished so far, shown until the full report arrives. */
  liveMerged?: MergedFinding[];
  requested?: ToolName[];
  aiAgrees?: Set<string>;
  extra?: { id: string; title: ReactNode; body: ReactNode }[];
}) {
  const tools = report?.tools ?? live;
  const pending = report ? [] : requested.filter((t) => !tools[t] || ["queued", "running"].includes(tools[t]!.status));
  const anyDone = requested.some((t) => tools[t] && !["queued", "running"].includes(tools[t]!.status));
  return (
    <section className="panel results" aria-label="Results">
      {report && !report.compile.ok && (
        <div className="error" role="alert">
          <strong>The contract did not compile</strong> (solc {report.compile.solc_version ?? "?"}):
          <pre>{report.compile.errors.join("\n")}</pre>
        </div>
      )}
      <Tabs
        label="Audit results"
        tabs={[
          {
            id: "merged",
            title: "Merged report",
            body: report ? (
              <MergedReport merged={report.merged} aiAgrees={aiAgrees} />
            ) : anyDone ? (
              <MergedReport merged={liveMerged} pending={pending} aiAgrees={aiAgrees} />
            ) : (
              <p className="muted">The ranking appears as soon as the first tool finishes (Slither usually takes a few seconds).</p>
            ),
          },
          ...TOOLS.map((t) => ({
            id: t,
            title: (
              <>
                {t[0].toUpperCase() + t.slice(1)} {tools[t] && <span className={`dot status-${tools[t]!.status}`} aria-label={STATUS_TEXT[tools[t]!.status]} />}
              </>
            ),
            body: <ToolTab tool={t} result={tools[t]} />,
          })),
          ...(extra ?? []),
        ]}
      />
    </section>
  );
}
