import type { ReactNode } from "react";

const REPO = import.meta.env.VITE_GITHUB_REPO ?? "MuhammadAlii1998/smartaudit";
const RELEASES = `https://github.com/${REPO}/releases/latest`;

export function DownloadPage({ nav }: { nav: ReactNode }) {
  return (
    <div className="app">
      <header className="top">
        <h1>SmartAudit desktop</h1>
        {nav}
      </header>
      <section className="panel">
        <h2>Audits that never leave your computer</h2>
        <p>
          The desktop app runs Slither, Mythril, Echidna and the chat model on your own machine. After the first model
          download it works offline. Results are kept in an encrypted store on your disk.
        </p>
        <ul>
          <li>macOS (Apple Silicon and Intel), Windows 10/11 and Linux (AppImage, .deb).</li>
          <li>16 GB of memory recommended (Gemma 4 12B, 4-bit). With 8 GB the app uses Gemma 4 E4B.</li>
          <li>The app ships with the latest shared model version and updates itself from GitHub Releases.</li>
        </ul>
        <p>
          <a className="button primary" href={RELEASES} data-testid="download-link">
            Download the latest release
          </a>
        </p>
        <p className="muted">
          The installers are not signed with a paid certificate yet, so macOS and Windows show a warning the first time
          you open them. Check the SHA-256 sum printed on the release page before installing.
        </p>
      </section>
    </div>
  );
}

export function PrivacyPage({ nav }: { nav: ReactNode }) {
  return (
    <div className="app">
      <header className="top">
        <h1>Privacy</h1>
        {nav}
      </header>
      <section className="panel">
        <h2>The web app</h2>
        <ul>
          <li>Your contract is sent to the SmartAudit server only to run the three tools. Each tool runs in its own container with no network access, a read-only file system and limits on time and memory.</li>
          <li>The files are deleted when the run ends. The report stays in the server's memory until you close it, at most 15 minutes. No contract text, file name or finding is written to logs. No copy is kept.</li>
          <li>The chat model runs inside your browser. Your messages are not sent to any server.</li>
        </ul>
        <h2>The desktop app</h2>
        <ul>
          <li>Everything runs on your computer. Nothing is sent anywhere, except the model download and updates, which send no contract data.</li>
        </ul>
        <h2>Sharing knowledge (off by default)</h2>
        <ul>
          <li>After an audit, you may choose to share an abstract pattern: the vulnerability class, the code shape, which tools found it, the type of fix and whether the re-run passed. You see the exact package before it is sent.</li>
          <li>A package never contains source code, comments, names, addresses or chat text; a scanner rejects any package that does.</li>
          <li>You can withdraw a contribution until it enters a training run. After that it is aggregated with others and can no longer be traced to you.</li>
        </ul>
        <p>See PRIVACY.md in the repository for the full statement.</p>
      </section>
    </div>
  );
}
