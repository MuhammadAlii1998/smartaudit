import type { CheckedIssue } from "../review";
import { CLASS_LABEL, type ToolName } from "../types";
import { severityLabel } from "./Results";

export type ReviewStatus = "no-model" | "waiting-model" | "needs-consent" | "running" | "done" | "error";

export interface ReviewState {
  status: ReviewStatus;
  issues: CheckedIssue[];
  error?: string;
  seconds?: number;
  model?: string;
}

interface Props {
  state: ReviewState;
  /** Tools that have not finished yet: their confirmation may still come. */
  pending: ToolName[];
  onRun(): void;
}

const name = (t: string) => t[0].toUpperCase() + t.slice(1);

export function AiReview({ state, pending, onRun }: Props) {
  return (
    <div className="ai-review" data-testid="ai-review">
      <p className="note-ai" role="note">
        <strong>AI opinion, not verified.</strong> The model read the code but did not run it, so it can miss problems or report
        ones that are not there. An item counts as confirmed only when a tool reports the same problem in the same place;
        confirmed items are listed first. The merged report and its scores use the tools only.
      </p>
      {state.status === "no-model" && <p className="muted">No chat model is available on this device, so there is no AI review. The tool results are complete without it.</p>}
      {state.status === "waiting-model" && <p className="muted">Load the model in the Assistant panel; the review then starts by itself.</p>}
      {state.status === "needs-consent" && (
        <p>
          The selected model is an external service.{" "}
          <button type="button" onClick={onRun}>
            Send the contract to {state.model} for a review
          </button>
        </p>
      )}
      {state.status === "running" && (
        <p role="status" aria-live="polite">
          {state.model} is reading the contract…
        </p>
      )}
      {state.status === "error" && (
        <p className="error" role="alert">
          The AI review failed: {state.error}{" "}
          <button type="button" className="link" onClick={onRun}>
            Try again
          </button>
        </p>
      )}
      {state.status === "done" && (
        <>
          <p className="muted">
            {state.model}
            {state.seconds !== undefined ? `, ${state.seconds.toFixed(1)} s` : ""}. {state.issues.length === 0 ? "The model reported no issues." : `${state.issues.length} item(s).`}
          </p>
          <ul className="findings">
            {state.issues.map((i, n) => (
              <li key={n} className={`sev-${i.severity}`} data-testid="ai-issue">
                <span className="sev">{severityLabel(i.severity)}</span> <strong>{CLASS_LABEL[i.vuln_class]}</strong>
                {i.confirmedBy.length > 0 ? (
                  <span className="badge confirmed">Confirmed by {i.confirmedBy.map(name).join(", ")}</span>
                ) : i.unknownLocation ? (
                  <span className="badge warn">Location not found in the code</span>
                ) : (
                  <span className="badge unconfirmed">{pending.length ? `Not confirmed yet (${pending.map(name).join(", ")} still running)` : "No tool confirmed this"}</span>
                )}
                <div className="where">
                  {[i.contract && i.function ? `${i.contract}.${i.function}` : i.function ?? i.contract, i.line ? `line ${i.line}` : null].filter(Boolean).join(", ") || "no location given"}
                </div>
                <p>{i.reason}</p>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
