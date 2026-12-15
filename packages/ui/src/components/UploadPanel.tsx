import { useRef, useState } from "react";
import type { Depth, SourceFile, ToolName } from "../types";
import { TOOLS } from "../types";

interface Props {
  mode: "web" | "desktop";
  privacyNotice: string;
  busy: boolean;
  onSubmit(files: SourceFile[], tools: ToolName[], depth: Depth): void;
}

const EXAMPLE = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
`;

export function UploadPanel({ mode, privacyNotice, busy, onSubmit }: Props) {
  const [files, setFiles] = useState<SourceFile[]>([]);
  const [paste, setPaste] = useState("");
  const [pasteName, setPasteName] = useState("Contract.sol");
  const [tools, setTools] = useState<ToolName[]>([...TOOLS]);
  const [depth, setDepth] = useState<Depth>("quick");
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);

  async function onFiles(list: FileList | null) {
    if (!list) return;
    const read = await Promise.all(
      [...list]
        .filter((f) => f.name.endsWith(".sol"))
        .map(async (f) => ({ path: (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name, content: await f.text() })),
    );
    if (!read.length) setError("Choose .sol files.");
    else setError(null);
    setFiles((prev) => [...prev.filter((p) => !read.some((r) => r.path === p.path)), ...read]);
  }

  function submit() {
    const all = [...files];
    if (paste.trim()) {
      const name = pasteName.trim().endsWith(".sol") ? pasteName.trim() : `${pasteName.trim() || "Contract"}.sol`;
      all.push({ path: name, content: paste });
    }
    if (!all.length) return setError("Paste a contract or upload .sol files.");
    if (!tools.length) return setError("Choose at least one tool.");
    setError(null);
    onSubmit(all, tools, depth);
  }

  return (
    <section className="panel upload" aria-labelledby="upload-title">
      <h2 id="upload-title">Audit a contract</h2>
      <p className={`privacy ${mode}`} role="note" data-testid="privacy-notice">
        <strong>{mode === "web" ? "Where your contract goes: " : "Private: "}</strong>
        {privacyNotice}
      </p>

      <label htmlFor="paste">Paste Solidity</label>
      <div className="row">
        <input
          aria-label="File name for the pasted contract"
          className="filename"
          value={pasteName}
          onChange={(e) => setPasteName(e.target.value)}
        />
        <button type="button" className="link" onClick={() => setPaste(EXAMPLE)}>
          Use an example
        </button>
      </div>
      <textarea
        id="paste"
        spellCheck={false}
        value={paste}
        onChange={(e) => setPaste(e.target.value)}
        placeholder="pragma solidity ^0.8.20; …"
        rows={14}
      />

      <div className="row">
        <button type="button" onClick={() => input.current?.click()}>
          Upload .sol files…
        </button>
        <input ref={input} type="file" accept=".sol" multiple hidden onChange={(e) => onFiles(e.target.files)} data-testid="file-input" />
        {files.length > 0 && (
          <ul className="file-list" aria-label="Uploaded files">
            {files.map((f) => (
              <li key={f.path}>
                {f.path}{" "}
                <button type="button" className="link" aria-label={`Remove ${f.path}`} onClick={() => setFiles(files.filter((x) => x.path !== f.path))}>
                  remove
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      <fieldset className="tools">
        <legend>Tools</legend>
        {TOOLS.map((t) => (
          <label key={t}>
            <input
              type="checkbox"
              checked={tools.includes(t)}
              onChange={(e) => setTools(e.target.checked ? [...tools, t] : tools.filter((x) => x !== t))}
            />{" "}
            {t[0].toUpperCase() + t.slice(1)}
            {t === "mythril" && <span className="hint"> (slow)</span>}
          </label>
        ))}
      </fieldset>

      <fieldset className="depth">
        <legend>Depth</legend>
        <label>
          <input type="radio" name="depth" value="quick" checked={depth === "quick"} onChange={() => setDepth("quick")} /> Quick audit
          <span className="hint"> Slither's results in seconds; Mythril and Echidna with shorter limits (usually under a minute, at most about 2½).</span>
        </label>
        <label>
          <input type="radio" name="depth" value="full" checked={depth === "full"} onChange={() => setDepth("full")} /> Full audit
          <span className="hint"> Deeper Mythril search and 20,000 Echidna runs (up to 5 minutes). Use it before a release.</span>
        </label>
      </fieldset>

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <button type="button" className="primary" disabled={busy} onClick={submit}>
        {busy ? "Running…" : "Run audit"}
      </button>
    </section>
  );
}
