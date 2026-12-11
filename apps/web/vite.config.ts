import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, type Plugin } from "vite";

/** Hosts WebLLM downloads model weights (Hugging Face and its CDN) and model code (GitHub raw) from. */
const MODEL_HOSTS = ["https://huggingface.co", "https://*.huggingface.co", "https://*.hf.co", "https://raw.githubusercontent.com"];

function origin(url: string | undefined, fallback: string): string {
  try {
    return new URL(url ?? fallback).origin;
  } catch {
    return fallback;
  }
}

/**
 * Writes Cloudflare Pages' `_headers` with a Content-Security-Policy that names the exact analysis
 * and contribution hosts of this build, so the page cannot send data anywhere else.
 */
function securityHeaders(env: Record<string, string>): Plugin {
  return {
    name: "smartaudit-security-headers",
    apply: "build",
    generateBundle() {
      const connect = ["'self'", origin(env.VITE_API_BASE, "http://localhost:8787"), origin(env.VITE_CONTRIB_BASE, "http://localhost:8788"), ...MODEL_HOSTS];
      const csp = [
        "default-src 'self'",
        "script-src 'self' 'wasm-unsafe-eval' https://challenges.cloudflare.com",
        `connect-src ${[...new Set(connect)].join(" ")}`,
        "frame-src https://challenges.cloudflare.com",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "worker-src 'self' blob:",
        "base-uri 'none'",
        "form-action 'none'",
      ].join("; ");
      const headers = [
        "/*",
        "  X-Content-Type-Options: nosniff",
        "  Referrer-Policy: no-referrer",
        "  Permissions-Policy: camera=(), microphone=(), geolocation=()",
        "  Cross-Origin-Opener-Policy: same-origin",
        `  Content-Security-Policy: ${csp}`,
        "",
      ].join("\n");
      this.emitFile({ type: "asset", fileName: "_headers", source: headers });
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  return {
    plugins: [react(), securityHeaders({ ...env, ...process.env } as Record<string, string>)],
    // The WebLLM runtime is one lazy chunk of about 6 MB, fetched only when the user loads the chat model.
    build: { target: "es2022", sourcemap: false, chunkSizeWarningLimit: 7000 },
    optimizeDeps: { exclude: ["@mlc-ai/web-llm"] },
  };
});
