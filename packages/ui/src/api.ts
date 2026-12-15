import type { AuditState, CompileResult, Depth, Report, SourceFile, ToolName } from "./types";

/** The analysis service: the project's server (web) or the local sidecar (desktop). */
export interface AnalysisClient {
  readonly kind: "web" | "desktop";
  info(): Promise<{ privacy_notice: string; mode: string }>;
  audit(files: SourceFile[], tools: ToolName[], onState: (s: AuditState) => void, signal?: AbortSignal, depth?: Depth): Promise<Report>;
  compile(files: SourceFile[]): Promise<CompileResult>;
}

function clientId(): string {
  const key = "smartaudit.client-id";
  try {
    let id = localStorage.getItem(key);
    if (!id) {
      id = crypto.randomUUID();
      localStorage.setItem(key, id);
    }
    return id;
  } catch {
    return crypto.randomUUID();
  }
}

export class HttpAnalysisClient implements AnalysisClient {
  constructor(
    private base: string,
    readonly kind: "web" | "desktop" = "web",
    private getTurnstileToken?: () => Promise<string | undefined>,
    private pollMs = 1000,
  ) {}

  private async req<T>(path: string, init: RequestInit = {}): Promise<T> {
    const r = await fetch(this.base + path, {
      ...init,
      headers: { "content-type": "application/json", "x-client-id": clientId(), ...(init.headers || {}) },
    });
    if (!r.ok) {
      let detail = `${r.status} ${r.statusText}`;
      try {
        const j = await r.json();
        if (j.detail) detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
      } catch {
        /* keep status text */
      }
      throw new Error(detail);
    }
    return r.status === 204 ? (undefined as T) : r.json();
  }

  info() {
    return this.req<{ privacy_notice: string; mode: string }>("/api/info");
  }

  async audit(files: SourceFile[], tools: ToolName[], onState: (s: AuditState) => void, signal?: AbortSignal, depth: Depth = "full") {
    const turnstile_token = this.getTurnstileToken ? await this.getTurnstileToken() : undefined;
    const job = await this.req<AuditState>("/api/audits", {
      method: "POST",
      body: JSON.stringify({ files, tools, depth, turnstile_token }),
    });
    try {
      for (;;) {
        if (signal?.aborted) throw new DOMException("Cancelled", "AbortError");
        const s = await this.req<AuditState>(`/api/audits/${job.id}`);
        onState(s);
        if (s.status === "done" && s.report) return s.report;
        if (s.status === "error") throw new Error(s.error || "The audit failed.");
        await new Promise((res) => setTimeout(res, this.pollMs));
      }
    } finally {
      // Ask the server to drop the report now instead of waiting for its expiry.
      this.req(`/api/audits/${job.id}`, { method: "DELETE" }).catch(() => undefined);
    }
  }

  compile(files: SourceFile[]) {
    return this.req<CompileResult>("/api/compile", { method: "POST", body: JSON.stringify({ files }) });
  }
}
