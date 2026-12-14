import { useEffect, useState, type ReactNode } from "react";

const REPO = import.meta.env.VITE_GITHUB_REPO ?? "MuhammadAlii1998/smartaudit";
const RELEASES = `https://github.com/${REPO}/releases`;
// GitHub redirects these to the newest published release, and serves each file as an attachment,
// so the browser saves it straight away. The release workflow uploads the files under these names.
const LATEST = `${RELEASES}/latest/download`;

type Platform = "mac-arm" | "mac-intel" | "windows" | "linux";

export const INSTALLERS: { id: string; platform: Platform; label: string; file: string }[] = [
  { id: "mac-arm", platform: "mac-arm", label: "macOS · Apple Silicon (M1 or later)", file: "SmartAudit-macOS-AppleSilicon.dmg" },
  { id: "mac-intel", platform: "mac-intel", label: "macOS · Intel", file: "SmartAudit-macOS-Intel.dmg" },
  { id: "windows", platform: "windows", label: "Windows 10/11 · 64-bit installer", file: "SmartAudit-Windows-x64-setup.exe" },
  { id: "windows-msi", platform: "windows", label: "Windows 10/11 · MSI (managed machines)", file: "SmartAudit-Windows-x64.msi" },
  { id: "linux", platform: "linux", label: "Linux · AppImage (any distribution)", file: "SmartAudit-Linux-x86_64.AppImage" },
  { id: "linux-deb", platform: "linux", label: "Linux · .deb (Debian, Ubuntu)", file: "SmartAudit-Linux-amd64.deb" },
  { id: "linux-rpm", platform: "linux", label: "Linux · .rpm (Fedora, RHEL)", file: "SmartAudit-Linux-x86_64.rpm" },
];

const PRIMARY_LABEL: Record<Platform, string> = {
  "mac-arm": "Download for macOS (Apple Silicon)",
  "mac-intel": "Download for macOS (Intel)",
  windows: "Download for Windows",
  linux: "Download for Linux (AppImage)",
};

type UAData = { platform?: string; getHighEntropyValues?(h: string[]): Promise<{ architecture?: string }> };

function guessOs(): "mac" | "windows" | "linux" | null {
  const ua = navigator.userAgent;
  const hint = ((navigator as unknown as { userAgentData?: UAData }).userAgentData?.platform ?? "").toLowerCase();
  if (/iphone|ipad|android/i.test(ua)) return null; // phones and tablets cannot run the desktop app
  if (hint === "macos" || /Macintosh|Mac OS X/.test(ua)) return "mac";
  if (hint === "windows" || /Windows/.test(ua)) return "windows";
  if (hint === "linux" || /Linux|X11/.test(ua)) return "linux";
  return null;
}

/** Apple Silicon or Intel. Chromium tells us; other browsers leak it through the WebGL renderer. */
async function macArch(): Promise<"mac-arm" | "mac-intel"> {
  try {
    const data = (navigator as unknown as { userAgentData?: UAData }).userAgentData;
    const arch = (await data?.getHighEntropyValues?.(["architecture"]))?.architecture;
    if (arch === "arm") return "mac-arm";
    if (arch === "x86") return "mac-intel";
  } catch {
    /* fall through */
  }
  try {
    const gl = document.createElement("canvas").getContext("webgl");
    const ext = gl?.getExtension("WEBGL_debug_renderer_info");
    const renderer = String((ext && gl?.getParameter(ext.UNMASKED_RENDERER_WEBGL)) ?? "");
    if (/Intel|AMD|Radeon|NVIDIA/i.test(renderer)) return "mac-intel";
  } catch {
    /* fall through */
  }
  return "mac-arm"; // every Mac sold since 2021
}

export function DownloadPage({ nav }: { nav: ReactNode }) {
  const [platform, setPlatform] = useState<Platform | null>(null);

  useEffect(() => {
    let live = true;
    const os = guessOs();
    if (os === "mac") void macArch().then((p) => live && setPlatform(p));
    else setPlatform(os);
    return () => {
      live = false;
    };
  }, []);

  const primary = INSTALLERS.find((i) => i.id === platform);

  return (
    <div className="app">
      <header className="top">
        <h1>SmartAudit desktop</h1>
        {nav}
      </header>
      <section className="panel download">
        <h2>Audits that never leave your computer</h2>
        <p>
          The desktop app runs Slither, Mythril, Echidna and the chat model on your own machine. After the first model
          download it works offline. Results are kept in an encrypted store on your disk.
        </p>

        {primary ? (
          <p className="download-primary">
            <a className="button primary" href={`${LATEST}/${primary.file}`} data-testid="download-primary">
              {PRIMARY_LABEL[primary.platform]}
            </a>
            <span className="muted">{primary.file}</span>
          </p>
        ) : (
          <p className="muted" data-testid="download-unknown">
            Choose the installer for your computer below. The desktop app runs on macOS, Windows and Linux.
          </p>
        )}

        <h3>All installers</h3>
        <ul className="download-list">
          {INSTALLERS.map((i) => (
            <li key={i.id}>
              <span>{i.label}</span>
              <a href={`${LATEST}/${i.file}`} data-testid={`download-${i.id}`}>
                {i.file}
              </a>
            </li>
          ))}
        </ul>
        <p className="muted">
          <a href={`${LATEST}/SHA256SUMS.txt`}>SHA-256 checksums</a> · <a href={`${RELEASES}/latest`}>Release notes</a> ·{" "}
          <a href={RELEASES}>Older versions</a>
        </p>

        <h3>Before you install</h3>
        <ul>
          <li>Docker Desktop, or Slither, Mythril and Echidna on your PATH, to run the analysis tools.</li>
          <li>16 GB of memory recommended for the chat model. The app picks a smaller model on 8 GB machines.</li>
          <li>Installed copies update themselves from signed releases.</li>
        </ul>

        <h3>First launch</h3>
        <p className="muted">The installers are not signed with a paid certificate yet, so the first launch shows a warning.</p>
        <ul>
          <li>
            <strong>macOS</strong>: open the .dmg and drag SmartAudit to Applications. If macOS says it cannot verify the app,
            open System Settings → Privacy &amp; Security and choose <em>Open Anyway</em>.
          </li>
          <li>
            <strong>Windows</strong>: if SmartScreen appears, choose <em>More info</em>, then <em>Run anyway</em>.
          </li>
          <li>
            <strong>Linux</strong>: <code>chmod +x SmartAudit-Linux-x86_64.AppImage</code>, then run it.
          </li>
        </ul>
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
