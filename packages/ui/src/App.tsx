import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { AnalysisClient } from "./api";
import type { AssistantContext, AssistantEvent } from "./assistant";
import { applyFix } from "./compare";
import { AiReview, type ReviewState } from "./components/AiReview";
import { ChatPanel } from "./components/ChatPanel";
import { FixPanel } from "./components/FixView";
import { ResultsView } from "./components/Results";
import { UploadPanel } from "./components/UploadPanel";
import type { ChatEngine } from "./llm";
import { checkReview, mergedAgreement, runReview, type AiIssue } from "./review";
import { TOOLS, type AuditState, type CompileResult, type Depth, type MergedFinding, type Report, type SourceFile, type ToolName, type ToolResult } from "./types";

/** Reports of this session, so the same files are not audited twice. Memory only, never stored. */
const MAX_CACHED = 20;
function cacheKey(files: SourceFile[], tools: ToolName[], depth: Depth): string {
  const fs = [...files].sort((a, b) => a.path.localeCompare(b.path)).map((f) => [f.path, f.content]);
  return JSON.stringify([fs, [...tools].sort(), depth]);
}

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
  const [liveMerged, setLiveMerged] = useState<MergedFinding[]>([]);
  const [requested, setRequested] = useState<ToolName[]>(TOOLS);
  const [depth, setDepth] = useState<Depth>("quick");
  const [reused, setReused] = useState<Date | null>(null);
  const cache = useRef(new Map<string, { report: Report; at: Date }>());
  const [readyEngine, setReadyEngine] = useState<ChatEngine | null>(null);
  const [aiIssues, setAiIssues] = useState<AiIssue[]>([]);
  const [review, setReview] = useState<Omit<ReviewState, "issues">>({ status: "waiting-model" });
  const reviewRun = useRef(0);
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

  /** Run the tools, or return this session's earlier report of the same files, tools and depth. */
  const runTools = useCallback(
    async (f: SourceFile[], tools: ToolName[], d: Depth, onState: (s: AuditState) => void, force = false) => {
      const key = cacheKey(f, tools, d);
      const hit = cache.current.get(key);
      if (hit && !force) return { report: hit.report, reusedAt: hit.at };
      const report = await client.audit(f, tools, onState, undefined, d);
      cache.current.delete(key);
      cache.current.set(key, { report, at: new Date() });
      if (cache.current.size > MAX_CACHED) cache.current.delete(cache.current.keys().next().value!);
      return { report, reusedAt: null };
    },
    [client],
  );

  const audit = useCallback(
    async (f: SourceFile[], tools: ToolName[], d: Depth = "quick", force = false) => {
      setBusy(true);
      setError(null);
      setFiles(f);
      setRequested(tools);
      setDepth(d);
      setReused(null);
      setReport(null);
      setLive({});
      setLiveMerged([]);
      setProposal(null);
      setAfter(null);
      try {
        const { report: r, reusedAt } = await runTools(
          f,
          tools,
          d,
          (s: AuditState) => {
            setLive(s.tools);
            setLiveMerged(s.merged ?? []);
            setQueuePos(s.status === "queued" ? s.position : 0);
          },
          force,
        );
        setReport(r);
        setReused(reusedAt);
        if (!reusedAt) onAudit?.(f, r);
      } catch (e) {
        setError((e as Error).message);
      } finally {
        setBusy(false);
        setQueuePos(0);
      }
    },
    [runTools, onAudit],
  );

  // ---- AI review: starts with the audit when a local model is loaded; never mixed into the scores.
  const startReview = useCallback(
    async (f: SourceFile[], eng: ChatEngine) => {
      const id = ++reviewRun.current;
      setAiIssues([]);
      setReview({ status: "running", model: eng.label });
      const t0 = performance.now();
      try {
        const issues = await runReview(eng, f);
        if (id !== reviewRun.current) return;
        setAiIssues(issues);
        setReview({ status: "done", model: eng.label, seconds: (performance.now() - t0) / 1000 });
      } catch (e) {
        if (id !== reviewRun.current) return;
        setReview({ status: "error", model: eng.label, error: (e as Error).message });
      }
    },
    [],
  );

  useEffect(() => {
    reviewRun.current++;
    setAiIssues([]);
    if (!files) return;
    if (!engine && !readyEngine) setReview({ status: "no-model" });
    else if (!readyEngine) setReview({ status: "waiting-model" });
    else if (readyEngine.external) setReview({ status: "needs-consent", model: readyEngine.label });
    else void startReview(files, readyEngine);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [files, readyEngine]);

  const toolFindings = useMemo(() => Object.values(report?.tools ?? live).flatMap((r) => r?.findings ?? []), [report, live]);
  const checkedIssues = useMemo(() => checkReview(aiIssues, toolFindings), [aiIssues, toolFindings]);
  const aiAgrees = useMemo(() => mergedAgreement(aiIssues, report?.merged ?? liveMerged), [aiIssues, report, liveMerged]);
  const pending = report ? [] : requested.filter((t) => !live[t] || ["queued", "running"].includes(live[t]!.status));

  const ctx: AssistantContext | null = useMemo(() => {
    if (!files || !report) return null;
    return {
      files,
      report,
      proposal,
      runTools: async (tools, fs) => (await runTools(fs, tools, depth, () => undefined)).report,
      compile: (fs) => client.compile(fs),
    };
  }, [files, report, proposal, client, runTools, depth]);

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
      // Same depth as the original audit, so the before/after comparison is fair.
      setAfter((await runTools(proposal, TOOLS, depth, () => undefined)).report);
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
                    {queuePos > 0 ? `Waiting in the queue (position ${queuePos})…` : `${depth === "quick" ? "Quick" : "Full"} audit: running the tools…`}
                  </span>
                )}
                {reused && !busy && (
                  <span className="reused" role="status">
                    Same files as the audit at {reused.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}: result reused.{" "}
                    <button type="button" className="link" onClick={() => audit(files, requested, depth, true)}>
                      Run again
                    </button>
                  </span>
                )}
                <span className="muted">{files.map((f) => f.path).join(", ")}</span>
              </div>
              <ResultsView
                report={report}
                live={live}
                liveMerged={liveMerged}
                requested={requested}
                aiAgrees={aiAgrees}
                extra={[
                  {
                    id: "ai",
                    title: (
                      <>
                        AI review {review.status === "running" && <span className="dot status-running" aria-label="Running…" />}
                      </>
                    ),
                    body: (
                      <AiReview
                        state={{ ...review, issues: checkedIssues }}
                        pending={pending}
                        onRun={() => files && readyEngine && startReview(files, readyEngine)}
                      />
                    ),
                  },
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
          <ChatPanel engine={engine} engineUnavailable={engineUnavailable} ctx={ctx} onEvent={onEvent} onReady={setReadyEngine} />
        </aside>
      </main>
    </div>
  );
}
