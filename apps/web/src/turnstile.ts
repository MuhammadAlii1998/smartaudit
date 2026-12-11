/** Cloudflare Turnstile (invisible mode). Only used when VITE_TURNSTILE_SITEKEY is set. */
declare global {
  interface Window {
    turnstile?: {
      render(el: HTMLElement, opts: { sitekey: string; size?: string; callback(token: string): void; "error-callback"?(): void }): string;
      reset(id: string): void;
      remove(id: string): void;
    };
  }
}

let loader: Promise<void> | null = null;

function load(): Promise<void> {
  loader ??= new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
    s.async = true;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error("Could not load the bot check."));
    document.head.appendChild(s);
  });
  return loader;
}

export async function turnstileToken(): Promise<string | undefined> {
  const sitekey = import.meta.env.VITE_TURNSTILE_SITEKEY;
  if (!sitekey) return undefined;
  await load();
  const el = document.createElement("div");
  el.style.display = "none";
  document.body.appendChild(el);
  try {
    return await new Promise<string>((resolve, reject) => {
      window.turnstile!.render(el, { sitekey, size: "invisible", callback: resolve, "error-callback": () => reject(new Error("Bot check failed.")) });
    });
  } finally {
    el.remove();
  }
}
