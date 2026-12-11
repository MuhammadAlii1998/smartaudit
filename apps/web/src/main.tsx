import { App, ConsentPanel, HttpAnalysisClient, WEB_MODELS, WebLLMEngine, hasWebGPU, type ChatEngine } from "@smartaudit/ui";
import "@smartaudit/ui/src/styles.css";
import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { DownloadPage, PrivacyPage } from "./pages";
import { turnstileToken } from "./turnstile";

const API_BASE = import.meta.env.VITE_API_BASE ?? "http://localhost:8787";
const CONTRIB_BASE = import.meta.env.VITE_CONTRIB_BASE ?? "http://localhost:8788";
const client = new HttpAnalysisClient(API_BASE, "web", import.meta.env.VITE_TURNSTILE_SITEKEY ? turnstileToken : undefined);

declare global {
  interface Window {
    __SMARTAUDIT_TEST_ENGINE__?: ChatEngine;
  }
}

/** Pick the browser model: Gemma 4 E2B where the GPU supports f16 shaders, else Qwen3.5 2B. */
async function pickEngine(): Promise<{ engine: ChatEngine | null; reason?: string }> {
  if (import.meta.env.VITE_E2E === "1" && window.__SMARTAUDIT_TEST_ENGINE__) return { engine: window.__SMARTAUDIT_TEST_ENGINE__ };
  if (!hasWebGPU()) return { engine: null, reason: "This browser has no WebGPU, so the chat model cannot run here. Try a recent Chrome or Edge, or the desktop app." };
  try {
    const gpu = (navigator as unknown as { gpu: { requestAdapter(): Promise<{ features: Set<string> } | null> } }).gpu;
    const adapter = await gpu.requestAdapter();
    if (!adapter) return { engine: null, reason: "WebGPU is present but no GPU adapter is available." };
    const f16 = adapter.features.has("shader-f16");
    const model = WEB_MODELS.find((m) => (f16 ? m.needsF16 : !m.needsF16)) ?? WEB_MODELS[2];
    return { engine: new WebLLMEngine(model.id) };
  } catch (e) {
    return { engine: null, reason: `WebGPU failed to start: ${(e as Error).message}` };
  }
}

function Root() {
  const [route, setRoute] = useState(location.hash);
  const [engine, setEngine] = useState<ChatEngine | null>(null);
  const [reason, setReason] = useState<string | undefined>("Checking for WebGPU…");
  useEffect(() => {
    const on = () => setRoute(location.hash);
    addEventListener("hashchange", on);
    pickEngine().then((r) => {
      setEngine(r.engine);
      setReason(r.reason);
    });
    return () => removeEventListener("hashchange", on);
  }, []);

  const nav = (
    <nav aria-label="Site" className="row" style={{ marginLeft: "auto" }}>
      <a href="#/">Audit</a>
      <a href="#/download">Desktop app</a>
      <a href="#/privacy">Privacy</a>
    </nav>
  );
  if (route === "#/download") return <DownloadPage nav={nav} />;
  if (route === "#/privacy") return <PrivacyPage nav={nav} />;
  return (
    <App
      client={client}
      engine={engine}
      engineUnavailable={reason}
      header={nav}
      consentSlot={(p) => <ConsentPanel {...p} base={CONTRIB_BASE} app="web" />}
    />
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
