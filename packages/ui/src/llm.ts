/**
 * Chat engines. All speak the OpenAI chat-completions message shape.
 *
 *  - WebLLMEngine: runs in the browser on WebGPU (web app). Chat text never leaves the page.
 *  - OpenAICompatEngine: a llama.cpp server on 127.0.0.1 (desktop), or, only after an explicit
 *    opt-in with a warning, a remote API with the user's own key (`external: true`).
 *
 * Tool calls use a plain-text protocol (a ```tool JSON block) so that every engine, including
 * small browser models without native function calling, can call the analysis tools.
 */

export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string;
  name?: string;
}

export interface ChatEngine {
  readonly id: string;
  readonly label: string;
  /** True if messages leave the user's device. Never the default. */
  readonly external: boolean;
  /** Characters of contract text that fit in the model's context next to the findings. */
  readonly contractBudget?: number;
  load(onProgress?: (text: string, fraction: number) => void): Promise<void>;
  complete(messages: ChatMessage[], signal?: AbortSignal): Promise<string>;
}

export function hasWebGPU(): boolean {
  return typeof navigator !== "undefined" && "gpu" in navigator && !!(navigator as { gpu?: unknown }).gpu;
}

export const WEB_MODELS = [
  // WebLLM prebuilt ids, checked in @mlc-ai/web-llm 0.2.89 (VRAM from its model list).
  // All have a 4,096-token context window, so the contract sent to them is trimmed (see assistant.ts).
  { id: "gemma-4-E2B-it-q4f16_1-MLC", label: "Gemma 4 E2B (4-bit)", vramMB: 3387, needsF16: true },
  { id: "gemma-4-E2B-it-q4f32_1-MLC", label: "Gemma 4 E2B (4-bit, f32)", vramMB: 3863, needsF16: false },
  { id: "Qwen3.5-2B-q4f16_1-MLC", label: "Qwen3.5 2B (4-bit)", vramMB: 2245, needsF16: false },
  { id: "Qwen3.5-4B-q4f16_1-MLC", label: "Qwen3.5 4B (4-bit)", vramMB: 3868, needsF16: false },
];

export class WebLLMEngine implements ChatEngine {
  readonly external = false;
  readonly contractBudget = 6_000;
  readonly id: string;
  readonly label: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private engine: any = null;
  // One generation at a time: the AI review and the chat share the model.
  private queue: Promise<unknown> = Promise.resolve();

  constructor(modelId = WEB_MODELS[0].id) {
    this.id = `webllm:${modelId}`;
    this.label = WEB_MODELS.find((m) => m.id === modelId)?.label ?? modelId;
  }

  async load(onProgress?: (text: string, fraction: number) => void) {
    if (!hasWebGPU()) throw new Error("This browser has no WebGPU, so the chat model cannot run here.");
    const modelId = this.id.slice("webllm:".length);
    const webllm = await import("@mlc-ai/web-llm");
    this.engine = await webllm.CreateMLCEngine(modelId, {
      initProgressCallback: (p: { text: string; progress: number }) => onProgress?.(p.text, p.progress),
    });
  }

  complete(messages: ChatMessage[], signal?: AbortSignal): Promise<string> {
    const run = this.queue.then(() => this.generate(messages, signal));
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async generate(messages: ChatMessage[], signal?: AbortSignal) {
    if (!this.engine) throw new Error("Model not loaded.");
    if (signal?.aborted) throw new DOMException("Cancelled", "AbortError");
    signal?.addEventListener("abort", () => this.engine?.interruptGenerate?.());
    const r = await this.engine.chat.completions.create({
      messages: toPlainRoles(messages),
      temperature: 0.2,
      max_tokens: 1500,
    });
    return r.choices[0]?.message?.content ?? "";
  }
}

export class OpenAICompatEngine implements ChatEngine {
  constructor(
    readonly id: string,
    readonly label: string,
    private baseUrl: string,
    private model: string,
    readonly external: boolean,
    private apiKey?: string,
  ) {
    if (!external && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?/.test(baseUrl)) {
      throw new Error("A local engine must point at 127.0.0.1 or localhost.");
    }
  }

  async load() {
    if (this.external) return;
    const r = await fetch(`${this.baseUrl}/health`).catch(() => null);
    if (!r || !r.ok) throw new Error("The local model server is not running yet.");
  }

  async complete(messages: ChatMessage[], signal?: AbortSignal) {
    const r = await fetch(`${this.baseUrl}/v1/chat/completions`, {
      method: "POST",
      signal,
      headers: { "content-type": "application/json", ...(this.apiKey ? { authorization: `Bearer ${this.apiKey}` } : {}) },
      body: JSON.stringify({ model: this.model, messages: toPlainRoles(messages), temperature: 0.2, max_tokens: 1500 }),
    });
    if (!r.ok) throw new Error(`Model server error ${r.status}`);
    const j = await r.json();
    return j.choices?.[0]?.message?.content ?? "";
  }
}

/** Some chat templates reject the "tool" role; send tool results as user turns with a clear label. */
export function toPlainRoles(messages: ChatMessage[]): { role: string; content: string }[] {
  return messages.map((m) =>
    m.role === "tool" ? { role: "user", content: `TOOL RESULT (${m.name ?? "tool"}):\n${m.content}` } : { role: m.role, content: m.content },
  );
}
