import { App, ConsentPanel, HttpAnalysisClient, OpenAICompatEngine, type ChatEngine, type ContributionStore, type Report, type SourceFile } from "@smartaudit/ui";
import "@smartaudit/ui/src/styles.css";
import { invoke } from "@tauri-apps/api/core";
import { check } from "@tauri-apps/plugin-updater";
import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";

interface Runtime {
  api_port: number;
  llama_port: number;
  contrib_base: string;
}

interface ModelStatus {
  ram_gb: number;
  manifest_version?: string;
  model?: string;
  present?: boolean;
  server?: boolean;
  error?: string;
  download: { status: string; done: number; total: number; error: string | null };
}

/** Withdrawal tokens live in the sidecar's encrypted store, not in browser storage. */
function encryptedTokenStore(api: string): ContributionStore {
  const cache: { packageId: string; token: string }[] = [];
  fetch(`${api}/api/desktop/store/contribution-tokens`)
    .then((r) => (r.ok ? r.json() : { tokens: [] }))
    .then((j) => cache.push(...(j.tokens ?? [])))
    .catch(() => undefined);
  const persist = () =>
    fetch(`${api}/api/desktop/store`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ id: "contribution-tokens", title: "contribution-tokens", record: { tokens: cache } }),
    }).catch(() => undefined);
  return {
    save(packageId, token) {
      cache.push({ packageId, token });
      persist();
    },
    list: () => [...cache],
    remove(packageId) {
      cache.splice(0, cache.length, ...cache.filter((x) => x.packageId !== packageId));
      persist();
    },
  };
}

function ModelPanel({ api, onReady }: { api: string; onReady(): void }) {
  const [s, setS] = useState<ModelStatus | null>(null);
  useEffect(() => {
    let stop = false;
    const tick = async () => {
      try {
        const r = await fetch(`${api}/api/desktop/model`);
        const j: ModelStatus = await r.json();
        if (!stop) setS(j);
        if (j.server) onReady();
      } catch {
        /* sidecar still starting */
      }
      if (!stop) setTimeout(tick, 1500);
    };
    tick();
    return () => {
      stop = true;
    };
  }, [api, onReady]);
  if (!s) return <span className="muted">Starting the local services…</span>;
  if (s.server) return <span className="badge status-ok">Model: {s.model} (local)</span>;
  if (s.error) return <span className="warn">{s.error}</span>;
  const pct = s.download.total ? Math.round((100 * s.download.done) / s.download.total) : 0;
  return (
    <span className="row">
      {!s.present && s.download.status !== "downloading" && (
        <button type="button" onClick={() => fetch(`${api}/api/desktop/model/download`, { method: "POST" })}>
          Download {s.model} (one time, then offline)
        </button>
      )}
      {s.download.status === "downloading" && <span role="status">Downloading {s.model}: {pct}%</span>}
      {s.download.status === "error" && <span className="error">Download failed: {s.download.error}</span>}
      {s.present && (
        <button type="button" onClick={() => fetch(`${api}/api/desktop/model/start`, { method: "POST" })}>
          Start the local model
        </button>
      )}
    </span>
  );
}

interface Saved {
  id: string;
  title: string;
  saved_at: number;
}

/** Audits kept in the encrypted local store: open or delete them. */
function SavedAudits({ api, version, onOpen }: { api: string; version: number; onOpen(r: { files: SourceFile[]; report: Report }): void }) {
  const [items, setItems] = useState<Saved[]>([]);
  const refresh = () =>
    fetch(`${api}/api/desktop/store`)
      .then((r) => r.json())
      .then((all: Saved[]) => setItems(all.filter((x) => x.title !== "contribution-tokens")))
      .catch(() => undefined);
  useEffect(() => {
    refresh();
  }, [api, version]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!items.length) return null;
  return (
    <details className="saved">
      <summary>Saved audits ({items.length}, encrypted on this computer)</summary>
      <ul>
        {items.map((it) => (
          <li key={it.id}>
            <span>{it.title}</span> <span className="muted">{new Date(it.saved_at * 1000).toLocaleString()}</span>{" "}
            <button type="button" onClick={() => fetch(`${api}/api/desktop/store/${it.id}`).then((r) => r.json()).then(onOpen)}>
              Open
            </button>{" "}
            <button type="button" onClick={() => fetch(`${api}/api/desktop/store/${it.id}`, { method: "DELETE" }).then(refresh)}>
              Delete
            </button>
          </li>
        ))}
      </ul>
    </details>
  );
}

function Root() {
  const [rt, setRt] = useState<Runtime | null>(null);
  const [engine, setEngine] = useState<ChatEngine | null>(null);
  const [opened, setOpened] = useState<{ files: SourceFile[]; report: Report } | null>(null);
  const [savedVersion, setSavedVersion] = useState(0);
  useEffect(() => {
    invoke<Runtime>("runtime_info").then(setRt);
    check()
      .then(async (u) => {
        if (u) await u.downloadAndInstall(); // applied on next launch
      })
      .catch(() => undefined); // offline: no update check
  }, []);
  if (!rt) return <p className="app">Starting SmartAudit…</p>;
  const api = `http://127.0.0.1:${rt.api_port}`;
  const client = new HttpAnalysisClient(api, "desktop", undefined, 750);
  const tokens = encryptedTokenStore(api);
  return (
    <App
      client={client}
      engine={engine}
      engineUnavailable="The local model is not running yet. Use the button at the top to download or start it."
      header={
        <>
          <ModelPanel
            api={api}
            onReady={() =>
              setEngine((e) => e ?? new OpenAICompatEngine("local", "Local model (llama.cpp)", `http://127.0.0.1:${rt.llama_port}`, "local", false))
            }
          />
          <SavedAudits api={api} version={savedVersion} onOpen={setOpened} />
        </>
      }
      opened={opened}
      consentSlot={(p) => <ConsentPanel {...p} base={rt.contrib_base} app="desktop" store={tokens} />}
    />
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
