import { useMemo, useState } from "react";
import type { ConsentSlotProps } from "../App";
import { buildPackage, scanPackage, type KnowledgePackage } from "../consent";
import { CLASS_LABEL } from "../types";

export interface ContributionStore {
  /** Where withdrawal tokens are kept: localStorage on the web, the encrypted store on desktop. */
  save(packageId: string, token: string): void;
  list(): { packageId: string; token: string }[];
  remove(packageId: string): void;
}

export const localTokenStore: ContributionStore = {
  save(id, token) {
    const all = this.list().filter((x) => x.packageId !== id);
    localStorage.setItem("smartaudit.contributions", JSON.stringify([...all, { packageId: id, token }]));
  },
  list() {
    try {
      return JSON.parse(localStorage.getItem("smartaudit.contributions") || "[]");
    } catch {
      return [];
    }
  },
  remove(id) {
    localStorage.setItem("smartaudit.contributions", JSON.stringify(this.list().filter((x) => x.packageId !== id)));
  },
};

/** A pseudonymous id per installation, used only to count independent contributors per pattern. */
export async function contributorId(): Promise<string> {
  let secret = localStorage.getItem("smartaudit.contributor-secret");
  if (!secret) {
    secret = crypto.randomUUID() + crypto.randomUUID();
    localStorage.setItem("smartaudit.contributor-secret", secret);
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

interface Props extends ConsentSlotProps {
  base: string;
  app: "web" | "desktop";
  store?: ContributionStore;
}

export function ConsentPanel({ before, after, base, app, store = localTokenStore }: Props) {
  const [open, setOpen] = useState(false); // sharing is off by default
  const [confirmed, setConfirmed] = useState<Set<string>>(new Set());
  const [status, setStatus] = useState<"idle" | "sending" | "sent" | "withdrawn" | "error">("idle");
  const [message, setMessage] = useState("");
  const [sent, setSent] = useState<KnowledgePackage | null>(null);

  const candidates = before.merged.filter((f) => f.severity >= 2 && f.vuln_class !== "other");
  // The package id is regenerated whenever the inputs change, so a withdrawn package is never reused.
  const pkg = useMemo(() => (candidates.length ? buildPackage(before, after, confirmed, app) : null), [before, after, confirmed, app, candidates.length]);
  const scan = pkg ? scanPackage(pkg) : null;

  async function send() {
    if (!pkg || !scan?.ok) return;
    setStatus("sending");
    try {
      const r = await fetch(`${base}/v1/contributions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ package: pkg, contributor: await contributorId(), consent_version: "1" }),
      });
      const j = await r.json();
      if (!r.ok) throw new Error(typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail));
      store.save(pkg.package_id, j.withdraw_token);
      setSent(pkg);
      setStatus("sent");
      setMessage("Thank you. You can withdraw this contribution until it enters a training run.");
    } catch (e) {
      setStatus("error");
      setMessage((e as Error).message);
    }
  }

  async function withdraw() {
    if (!sent) return;
    const tok = store.list().find((x) => x.packageId === sent.package_id)?.token;
    const r = await fetch(`${base}/v1/contributions/${sent.package_id}`, { method: "DELETE", headers: { "x-withdraw-token": tok ?? "" } });
    if (r.status === 204) {
      store.remove(sent.package_id);
      setStatus("withdrawn");
      setMessage("Withdrawn and deleted.");
    } else {
      const j = await r.json().catch(() => ({}));
      setMessage(j.detail ?? `Could not withdraw (${r.status}).`);
    }
  }

  return (
    <section className="panel consent" aria-labelledby="consent-title" data-testid="consent-panel">
      <h2 id="consent-title">Share what this audit taught (optional)</h2>
      <p>
        Sharing is <strong>off</strong>. If you turn it on for this contract, SmartAudit sends only the abstract pattern
        below: no code, comments, names, addresses or chat. It helps train the next shared model.
      </p>
      <label>
        <input type="checkbox" checked={open} onChange={(e) => setOpen(e.target.checked)} disabled={status === "sent"} data-testid="consent-toggle" /> Share knowledge from this
        contract
      </label>
      {open && !pkg && <p className="muted">There is nothing to share: no finding in the five vulnerability classes.</p>}
      {open && pkg && status !== "sent" && status !== "withdrawn" && (
        <>
          <fieldset>
            <legend>Mark the findings you have checked and believe are real (optional)</legend>
            {candidates.map((f, i) => (
              <label key={f.id} style={{ display: "block" }}>
                <input
                  type="checkbox"
                  checked={confirmed.has(f.id)}
                  onChange={(e) => {
                    const next = new Set(confirmed);
                    if (e.target.checked) next.add(f.id);
                    else next.delete(f.id);
                    setConfirmed(next);
                  }}
                />{" "}
                F{before.merged.indexOf(f) + 1}: {CLASS_LABEL[f.vuln_class]} ({f.tools.join(", ")})
              </label>
            ))}
          </fieldset>
          <p>This is exactly what would be sent:</p>
          <pre data-testid="package-preview">{JSON.stringify(pkg, null, 2)}</pre>
          {scan && !scan.ok && (
            <div className="error" role="alert">
              The privacy scanner blocked this package: {scan.problems.join(" ")}
            </div>
          )}
          <button type="button" className="primary" onClick={send} disabled={!scan?.ok || status === "sending"} data-testid="consent-send">
            {status === "sending" ? "Sending…" : "Send this package"}
          </button>
        </>
      )}
      {status === "sent" && (
        <button type="button" onClick={withdraw}>
          Withdraw this contribution
        </button>
      )}
      {message && (
        <p role="status" className={status === "error" ? "error" : "muted"}>
          {message}
        </p>
      )}
    </section>
  );
}
