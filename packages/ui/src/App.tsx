import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import type { AnalysisClient } from "./api";
import type { AssistantContext, AssistantEvent } from "./assistant";
import { applyFix } from "./compare";
import { ChatPanel } from "./components/ChatPanel";
import { FixPanel } from "./components/FixView";
import { ResultsView } from "./components/Results";
import { UploadPanel } from "./components/UploadPanel";
import type { ChatEngine } from "./llm";
import type { AuditState, CompileResult, Report, SourceFile, ToolName, ToolResult } from "./types";

export interface ConsentSlotProps {
  files: SourceFile[];
  before: Report;
  after: Report | null;
  fixed: boolean;
}

export interface AppProps {
  client: AnalysisClient;
  engine: ChatEngine | null;
  engineUnavailable?: string;
  /** The consent and sharing screen (milestone 7), rendered after an audit. */
  consentSlot?: (p: ConsentSlotProps) => ReactNode;
  header?: ReactNode;
  /** Called after each finished audit (the desktop app saves it to its encrypted store). */
  onAudit?: (files: SourceFile[], report: Report) => void;
  /** A saved audit to show instead of starting a new one (desktop history). */
  opened?: { files: SourceFile[]; report: Report } | null;
}

export function App({ client, engine, engineUnavailable, consentSlot, header, onAudit, opened }: AppProps) {
  const [notice, setNotice] = useState<string>("");
  const [files, setFiles] = useState<SourceFile[] | null>(null);
  const [live, setLive] = useState<Partial<Record<ToolName, ToolResult>>>({});
  const [report, setReport] = useState<Report | null>(null);
  const [queuePos, setQueuePos] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [proposal, setProposal] = useState<SourceFile[] | null>(null);
  const [proposalCompile, setProposalCompile] = useState<CompileResult | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [after, setAfter] = useState<Report | null>(null);
  const [rerunning, setRerunning] = useState(false);

  useEffect(() => {
    client
      .info()
      .then((i) => setNotice(i.privacy_notice))
      .catch(() =>
        setNotice(
          client.kind === "web"
            ? "The analysis server is not reachable right now."
            : "Everything runs on this computer: the tools, the model and the stored results.",
        ),
      );
  }, [client]);

  const audit = useCallback(
    async (f: SourceFile[], tools: ToolName[]) => {
      setBusy(true);
      setError(null);
      setFiles(f);
      setReport(null);
      setLive({});
      setProposal(null);
      setAfter(null);
      try {
        const r = await client.audit(f, tools, (s: AuditState) => {
          setLive(s.tools);
          setQueuePos(s.status === "queued" ? s.position : 0);
        });
        setReport(r);
        onAudit?.(f, r);
      } catch (e) {
        setError((e as Error).message);
      } finally {
        setBusy(false);
        setQueuePos(0);
      }
    },
    [client],
  );

  const ctx: AssistantContext | null = useMemo(() => {
    if (!files || !report) return null;
    return {
      files,
      report,
      proposal,
      runTools: (tools, fs) => client.audit(fs, tools, () => undefined),
      compile: (fs) => client.compile(fs),
    };
  }, [files, report, proposal, client]);

  const onEvent = useCallback((e: AssistantEvent) => {
    if (e.type === "proposal") {
      setProposal(e.files);
      setProposalCompile(e.compile);
      setAttempt(e.attempt);
      setAfter(null);
    }
  }, []);

  async function rerun() {
    if (!proposal) return;
    setRerunning(true);
    try {
      setAfter(await client.audit(proposal, ["slither", "mythril", "echidna"], () => undefined));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setRerunning(false);
    }
  }

  function accept() {
    if (!files || !proposal || !after) return;
    setFiles(applyFix(files, proposal));
    setReport(after);
    setProposal(null);
    setAfter(null);
  }

  return (
    <div className="app">
      <header className="top">
        <h1>SmartAudit</h1>
        <span className={`badge mode-${client.kind}`}>{client.kind === "web" ? "Web: tools run on the SmartAudit server" : "Desktop: everything stays on this computer"}</span>
        {header}
      </header>
      <main className="layout">
        <div className="main-col">
          {!files || (!busy && !report) ? (
            <UploadPanel mode={client.kind} privacyNotice={notice} busy={busy} onSubmit={audit} />
          ) : (
            <>
              <div className="row toolbar">
                <button type="button" onClick={() => { setFiles(null); setReport(null); }} disabled={busy}>
                  New audit
                </button>
                {busy && (
                  <span role="status" aria-live="polite">
                    {queuePos > 0 ? `Waiting in the queue (position ${queuePos})…` : "Running the tools…"}
                  </span>
                )}
                <span className="muted">{files.map((f) => f.path).join(", ")}</span>
              </div>
              <ResultsView
                report={report}
                live={live}
                extra={[
                  {
                    id: "fix",
                    title: "Fix and compare",
                    body: (
                      <FixPanel
                        original={files}
                        proposal={proposal}
                        compile={proposalCompile}
                        attempt={attempt}
                        before={report}
                        after={after}
                        rerunning={rerunning}
                        onRerun={rerun}
                        onAccept={accept}
                      />
                    ),
                  },
                ]}
              />
              {report && consentSlot && consentSlot({ files, before: report, after, fixed: !!after })}
            </>
          )}
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
        </div>
        <aside className="side-col">
          <ChatPanel engine={engine} engineUnavailable={engineUnavailable} ctx={ctx} onEvent={onEvent} />
        </aside>
      </main>
    </div>
  );
}
