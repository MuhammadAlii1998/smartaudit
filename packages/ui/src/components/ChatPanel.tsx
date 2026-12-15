import { useEffect, useRef, useState } from "react";
import { initialMessages, runAssistant, type AssistantContext, type AssistantEvent, type CitationCheck } from "../assistant";
import type { ChatEngine, ChatMessage } from "../llm";
import { OpenAICompatEngine } from "../llm";

interface Line {
  kind: "user" | "assistant" | "tool" | "note";
  text: string;
  check?: CitationCheck;
}

interface Props {
  engine: ChatEngine | null;
  engineUnavailable?: string;
  ctx: AssistantContext | null;
  onEvent(e: AssistantEvent): void;
  /** Called when a model is loaded and can answer (used to start the AI review). */
  onReady?(engine: ChatEngine): void;
}

export function ChatPanel({ engine: defaultEngine, engineUnavailable, ctx, onEvent, onReady }: Props) {
  const [engine, setEngine] = useState<ChatEngine | null>(defaultEngine);
  const [loaded, setLoaded] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lines, setLines] = useState<Line[]>([]);
  const [history, setHistory] = useState<ChatMessage[] | null>(null);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [byokOpen, setByokOpen] = useState(false);
  const abort = useRef<AbortController | null>(null);
  const end = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setEngine(defaultEngine);
  }, [defaultEngine]);
  useEffect(() => {
    // A new audit starts a new conversation.
    setHistory(null);
    setLines([]);
  }, [ctx?.files]);
  useEffect(() => {
    // Recent Chromium returns a Promise from scrollIntoView; an effect must not return it.
    void end.current?.scrollIntoView?.({ block: "end" });
  }, [lines]);

  async function load() {
    if (!engine) return;
    setError(null);
    setProgress("Starting…");
    try {
      await engine.load((t, f) => setProgress(`${t} (${Math.round(f * 100)}%)`));
      setLoaded(true);
      onReady?.(engine);
      setProgress(null);
    } catch (e) {
      setError((e as Error).message);
      setProgress(null);
    }
  }

  async function send(text: string) {
    if (!engine || !ctx || !text.trim()) return;
    setBusy(true);
    setError(null);
    const base = history ?? initialMessages(ctx, engine.contractBudget);
    const msgs: ChatMessage[] = [...base, { role: "user", content: text }];
    setLines((l) => [...l, { kind: "user", text }]);
    setInput("");
    abort.current = new AbortController();
    try {
      const out = await runAssistant(
        engine,
        msgs,
        ctx,
        (e) => {
          onEvent(e);
          if (e.type === "tool_call") setLines((l) => [...l, { kind: "tool", text: `Calling ${e.call.name}…` }]);
          if (e.type === "tool_result") setLines((l) => [...l, { kind: "tool", text: `${e.name}: ${e.summary}` }]);
          if (e.type === "proposal") setLines((l) => [...l, { kind: "note", text: `Proposed fix, attempt ${e.attempt}: ${e.compile.ok ? "compiles; see the Fix tab" : "does not compile"}` }]);
          if (e.type === "answer") setLines((l) => [...l, { kind: "assistant", text: e.text, check: e.check }]);
        },
        abort.current.signal,
      );
      setHistory(out);
    } catch (e) {
      if ((e as Error).name !== "AbortError") setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel chat" aria-labelledby="chat-title">
      <h2 id="chat-title">Assistant</h2>
      {!engine ? (
        <p className="muted" role="status">
          {engineUnavailable ?? "No chat model is available on this device."} The tool results still work.
        </p>
      ) : !loaded ? (
        <div className="model-load">
          <p>
            Model: <strong>{engine.label}</strong> {engine.external && <span className="badge warn">external API</span>}
          </p>
          <button type="button" onClick={load} disabled={!!progress}>
            {progress ? "Loading…" : "Load the model"}
          </button>
          {progress && (
            <p className="muted" role="status" aria-live="polite">
              {progress}
            </p>
          )}
        </div>
      ) : null}

      <div className="log" role="log" aria-live="polite">
        {lines.map((l, i) => (
          <div key={i} className={`msg ${l.kind}`}>
            <Body text={l.text} />
            {l.check && (l.check.unsupported.length > 0 || l.check.unknownIds.length > 0) && (
              <p className="warn" role="note">
                {l.check.unsupported.length > 0 && `${l.check.unsupported.length} paragraph(s) cite no tool result or knowledge case; treat them as unverified. `}
                {l.check.unknownIds.length > 0 && `Cites ids that do not exist: ${l.check.unknownIds.join(", ")}.`}
              </p>
            )}
          </div>
        ))}
        <div ref={end} />
      </div>

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      <form
        className="composer"
        onSubmit={(e) => {
          e.preventDefault();
          send(input);
        }}
      >
        <label htmlFor="chat-input" className="sr-only">
          Message
        </label>
        <textarea
          id="chat-input"
          rows={3}
          value={input}
          disabled={!loaded || !ctx || busy}
          placeholder={!ctx ? "Run an audit first." : !loaded ? "Load the model first." : "Ask about the findings, or: fix F1"}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              send(input);
            }
          }}
        />
        <div className="row">
          <button type="submit" className="primary" disabled={!loaded || !ctx || busy || !input.trim()}>
            Send
          </button>
          {busy && (
            <button type="button" onClick={() => abort.current?.abort()}>
              Stop
            </button>
          )}
          {ctx && loaded && !busy && (
            <>
              <button type="button" className="link" onClick={() => send("Explain the top finding and how to fix it.")}>
                Explain the top finding
              </button>
              <button type="button" className="link" onClick={() => send("Propose a minimal fix for F1, then check that it compiles.")}>
                Fix F1
              </button>
            </>
          )}
        </div>
      </form>

      <details className="byok" open={byokOpen} onToggle={(e) => setByokOpen((e.target as HTMLDetailsElement).open)}>
        <summary>Use an external model with my own key (not private)</summary>
        <ByokForm
          onUse={(eng) => {
            setEngine(eng);
            setLoaded(true);
            onReady?.(eng);
            setByokOpen(false);
          }}
        />
      </details>
    </section>
  );
}

function Body({ text }: { text: string }) {
  // Plain text with fenced code blocks; no HTML from the model is ever rendered.
  const parts = text.split(/```(?:\w+)?\n?/);
  return (
    <>
      {parts.map((p, i) => (i % 2 ? <pre key={i}>{p}</pre> : p.split(/\n{2,}/).map((para, j) => <p key={`${i}-${j}`}>{para}</p>)))}
    </>
  );
}

function ByokForm({ onUse }: { onUse(e: ChatEngine): void }) {
  const [url, setUrl] = useState("https://api.openai.com");
  const [model, setModel] = useState("");
  const [key, setKey] = useState("");
  const [ok, setOk] = useState(false);
  return (
    <div className="byok-form">
      <p className="warn" role="note">
        With this option, the contract, the findings and your messages are sent to the provider you name. SmartAudit
        does not do this by default. Use it only for contracts you are allowed to share. The key stays in this tab's memory.
      </p>
      <label>
        API base URL <input value={url} onChange={(e) => setUrl(e.target.value)} />
      </label>
      <label>
        Model name <input value={model} onChange={(e) => setModel(e.target.value)} />
      </label>
      <label>
        API key <input type="password" value={key} onChange={(e) => setKey(e.target.value)} autoComplete="off" />
      </label>
      <label>
        <input type="checkbox" checked={ok} onChange={(e) => setOk(e.target.checked)} /> I understand that this contract leaves my device.
      </label>
      <button type="button" disabled={!ok || !key || !model} onClick={() => onUse(new OpenAICompatEngine(`byok:${model}`, model, url.replace(/\/$/, ""), model, true, key))}>
        Use this model
      </button>
    </div>
  );
}
