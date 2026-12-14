"""Release helpers for the "Release desktop app" workflow. Standard library only.

    python .github/scripts/release.py check  v0.1.0          # tag matches every version field
    python .github/scripts/release.py notes  v0.1.0 OUT.md   # release notes from CHANGELOG.md
    python .github/scripts/release.py finalize v0.1.0 RELEASE_ID
        # on the draft release: add fixed-name copies of the installers (so the website can link to
        # releases/latest/download/<name>), SHA256SUMS.txt and one latest.json for the updater.

finalize needs GITHUB_TOKEN and GITHUB_REPOSITORY in the environment.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[2]

# Fixed public names -> how to recognise the versioned file tauri-action uploaded.
# The website links to https://github.com/<repo>/releases/latest/download/<fixed name>.
STABLE = {
    "SmartAudit-macOS-AppleSilicon.dmg": lambda n: n.endswith("_aarch64.dmg"),
    "SmartAudit-macOS-Intel.dmg": lambda n: n.endswith("_x64.dmg"),
    "SmartAudit-Windows-x64-setup.exe": lambda n: n.endswith("_x64-setup.exe"),
    "SmartAudit-Windows-x64.msi": lambda n: n.endswith("_x64_en-US.msi"),
    "SmartAudit-Linux-x86_64.AppImage": lambda n: n.endswith("_amd64.AppImage"),
    "SmartAudit-Linux-amd64.deb": lambda n: n.endswith("_amd64.deb"),
    "SmartAudit-Linux-x86_64.rpm": lambda n: n.endswith(".x86_64.rpm"),
}
REQUIRED = [
    "SmartAudit-macOS-AppleSilicon.dmg",
    "SmartAudit-macOS-Intel.dmg",
    "SmartAudit-Windows-x64-setup.exe",
    "SmartAudit-Linux-x86_64.AppImage",
]

# Updater platform keys -> how to recognise the signed update bundle. The first key per platform
# is the default the updater falls back to; the second names the bundle type explicitly.
UPDATER = [
    (("darwin-aarch64", "darwin-aarch64-app"), lambda n: n.endswith(".app.tar.gz") and "aarch64" in n),
    (("darwin-x86_64", "darwin-x86_64-app"), lambda n: n.endswith(".app.tar.gz") and ("_x64" in n or "x86_64" in n)),
    (("windows-x86_64", "windows-x86_64-nsis"), lambda n: n.endswith("_x64-setup.exe")),
    (("windows-x86_64-msi",), lambda n: n.endswith("_x64_en-US.msi")),
    (("linux-x86_64", "linux-x86_64-appimage"), lambda n: n.endswith("_amd64.AppImage")),
    (("linux-x86_64-deb",), lambda n: n.endswith("_amd64.deb")),
    (("linux-x86_64-rpm",), lambda n: n.endswith(".x86_64.rpm")),
]
UPDATER_REQUIRED = ["darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"]

GENERATED = set(STABLE) | {"SHA256SUMS.txt", "latest.json"}


# ---------------------------------------------------------------- pure helpers (unit-tested)

def version_of(tag: str) -> str:
    m = re.fullmatch(r"v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", tag)
    if not m:
        raise SystemExit(f"Tag {tag!r} is not semantic versioning (vMAJOR.MINOR.PATCH[-pre]).")
    return m.group(1)


def declared_versions(root: pathlib.Path = ROOT) -> dict[str, str]:
    cargo = (root / "apps/desktop/src-tauri/Cargo.toml").read_text()
    return {
        "apps/desktop/src-tauri/tauri.conf.json": json.loads((root / "apps/desktop/src-tauri/tauri.conf.json").read_text())["version"],
        "apps/desktop/src-tauri/Cargo.toml": re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M).group(1),
        "apps/desktop/package.json": json.loads((root / "apps/desktop/package.json").read_text())["version"],
    }


def changelog_section(text: str, version: str) -> str:
    """The body under '## <version>' (heading may carry a date), up to the next '## '."""
    m = re.search(rf"^## {re.escape(version)}(?:[ \t][^\n]*)?\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not m or not m.group(1).strip():
        raise SystemExit(f"CHANGELOG.md has no '## {version}' section. Add one before tagging.")
    return m.group(1).strip()


def stable_plan(names: list[str]) -> dict[str, str]:
    """fixed name -> source asset name. Fails if a required installer is missing or ambiguous."""
    plan: dict[str, str] = {}
    for fixed, match in STABLE.items():
        hits = [n for n in names if match(n) and n not in GENERATED]
        if len(hits) > 1:
            raise SystemExit(f"More than one asset matches {fixed}: {hits}")
        if hits:
            plan[fixed] = hits[0]
    missing = [f for f in REQUIRED if f not in plan]
    if missing:
        raise SystemExit(f"Installers missing from the release: {missing}. Assets: {sorted(names)}")
    return plan


def updater_manifest(version: str, notes: str, base_url: str, names: list[str],
                     signature_of, now: datetime | None = None) -> dict:
    """latest.json in the Tauri v2 format, built from the assets that have a .sig next to them."""
    present = set(names)
    platforms: dict[str, dict] = {}
    for keys, match in UPDATER:
        hits = [n for n in names if match(n) and n + ".sig" in present and n not in GENERATED]
        if not hits:
            continue
        entry = {"signature": signature_of(hits[0] + ".sig").strip(),
                 "url": f"{base_url}/{urllib.parse.quote(hits[0])}"}
        for k in keys:
            platforms[k] = entry
    missing = [k for k in UPDATER_REQUIRED if k not in platforms]
    if missing:
        raise SystemExit(f"No signed update bundle for {missing}. Was TAURI_SIGNING_PRIVATE_KEY set?")
    return {
        "version": version,
        "notes": notes,
        "pub_date": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platforms": platforms,
    }


def release_notes(version: str, tag: str, repo: str, changelog: str) -> str:
    base = f"https://github.com/{repo}/releases/download/{tag}"
    rows = [
        ("macOS, Apple Silicon (M1 or later)", "SmartAudit-macOS-AppleSilicon.dmg"),
        ("macOS, Intel", "SmartAudit-macOS-Intel.dmg"),
        ("Windows 10/11, 64-bit (installer)", "SmartAudit-Windows-x64-setup.exe"),
        ("Windows 10/11, 64-bit (MSI, for managed machines)", "SmartAudit-Windows-x64.msi"),
        ("Linux, AppImage (any distribution)", "SmartAudit-Linux-x86_64.AppImage"),
        ("Linux, Debian/Ubuntu", "SmartAudit-Linux-amd64.deb"),
        ("Linux, Fedora/RHEL", "SmartAudit-Linux-x86_64.rpm"),
    ]
    table = "\n".join(f"| {label} | [{name}]({base}/{name}) |" for label, name in rows)
    return f"""## What's new

{changelog_section(changelog, version)}

## Download

| System | File |
|---|---|
{table}

The app needs Docker Desktop, or Slither, Mythril and Echidna on your PATH, to run the analysis
tools. 16 GB of memory is recommended for the chat model. Installed copies update themselves.

## Verify the download

Every file's SHA-256 is listed in [SHA256SUMS.txt]({base}/SHA256SUMS.txt).

- macOS / Linux: `shasum -a 256 -c SHA256SUMS.txt --ignore-missing`
- Windows (PowerShell): `Get-FileHash .\\SmartAudit-Windows-x64-setup.exe -Algorithm SHA256`

## First launch

The installers are not signed with a paid certificate yet.

- **macOS**: if macOS says it cannot verify SmartAudit, open System Settings, then Privacy & Security,
  and choose **Open Anyway** next to the SmartAudit message.
- **Windows**: if SmartScreen appears, choose **More info**, then **Run anyway**.
- **Linux AppImage**: `chmod +x SmartAudit-Linux-x86_64.AppImage`, then run it.
"""


# ---------------------------------------------------------------- GitHub API

class GitHub:
    def __init__(self, repo: str, token: str):
        self.repo, self.token = repo, token

    def _req(self, url: str, method: str = "GET", data: bytes | None = None,
             accept: str = "application/vnd.github+json", ctype: str | None = None):
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        req.add_header("Accept", accept)
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        if ctype:
            req.add_header("Content-Type", ctype)
        return urllib.request.urlopen(req, timeout=600)

    def assets(self, release_id: str) -> list[dict]:
        out, page = [], 1
        while True:
            with self._req(f"https://api.github.com/repos/{self.repo}/releases/{release_id}/assets?per_page=100&page={page}") as r:
                batch = json.load(r)
            out += batch
            if len(batch) < 100:
                return out
            page += 1

    def download(self, asset: dict, dest: pathlib.Path) -> None:
        with self._req(asset["url"], accept="application/octet-stream") as r, open(dest, "wb") as f:
            while chunk := r.read(1 << 20):
                f.write(chunk)

    def delete(self, asset: dict) -> None:
        self._req(asset["url"], method="DELETE").close()

    def upload(self, release_id: str, path: pathlib.Path, name: str) -> None:
        url = f"https://uploads.github.com/repos/{self.repo}/releases/{release_id}/assets?name={urllib.parse.quote(name)}"
        self._req(url, method="POST", data=path.read_bytes(), ctype="application/octet-stream").close()


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- commands

def cmd_check(tag: str) -> None:
    version = version_of(tag)
    wrong = {f: v for f, v in declared_versions().items() if v != version}
    if wrong:
        raise SystemExit(f"Tag {tag} does not match the declared versions: {wrong}")
    changelog_section((ROOT / "CHANGELOG.md").read_text(), version)
    print(f"{tag}: versions and CHANGELOG agree")


def cmd_notes(tag: str, out: str) -> None:
    repo = os.environ.get("GITHUB_REPOSITORY", "MuhammadAlii1998/smartaudit")
    text = release_notes(version_of(tag), tag, repo, (ROOT / "CHANGELOG.md").read_text())
    pathlib.Path(out).write_text(text)
    print(f"wrote {out}")


def cmd_finalize(tag: str, release_id: str) -> None:
    repo, token = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"]
    gh = GitHub(repo, token)
    version = version_of(tag)
    assets = {a["name"]: a for a in gh.assets(release_id)}

    # Re-runs: drop what a previous finalize produced, so it is rebuilt from the real build output.
    for name in GENERATED & assets.keys():
        gh.delete(assets.pop(name))

    names = list(assets)
    plan = stable_plan(names)
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        sums: dict[str, str] = {}
        for name, asset in assets.items():
            dest = work / name
            print(f"download {name} ({asset['size']} bytes)")
            gh.download(asset, dest)
            if dest.stat().st_size != asset["size"]:
                raise SystemExit(f"Short download for {name}")
            sums[name] = sha256(dest)

        for fixed, source in plan.items():
            print(f"upload {fixed}  <-  {source}")
            gh.upload(release_id, work / source, fixed)
            sums[fixed] = sums[source]

        manifest = updater_manifest(
            version,
            changelog_section((ROOT / "CHANGELOG.md").read_text(), version),
            f"https://github.com/{repo}/releases/download/{tag}",
            names,
            lambda sig: (work / sig).read_text(),
        )
        (work / "latest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        gh.upload(release_id, work / "latest.json", "latest.json")
        sums["latest.json"] = sha256(work / "latest.json")

        lines = "".join(f"{sums[n]}  {n}\n" for n in sorted(sums) if not n.endswith(".sig"))
        (work / "SHA256SUMS.txt").write_text(lines)
        gh.upload(release_id, work / "SHA256SUMS.txt", "SHA256SUMS.txt")
    print(f"finalized {tag}: {len(plan)} fixed-name installers, latest.json, SHA256SUMS.txt")


def main(argv: list[str]) -> None:
    if len(argv) >= 2 and argv[0] == "check":
        return cmd_check(argv[1])
    if len(argv) >= 3 and argv[0] == "notes":
        return cmd_notes(argv[1], argv[2])
    if len(argv) >= 3 and argv[0] == "finalize":
        return cmd_finalize(argv[1], argv[2])
    raise SystemExit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except urllib.error.HTTPError as e:
        msg = f"GitHub API {e.code} on {e.url}: {e.read()[:500]!r}"
        print(f"::error::{msg}" if os.environ.get("GITHUB_ACTIONS") else msg, file=sys.stderr)
        sys.exit(1)
    except SystemExit as e:
        # In Actions, print the reason as an annotation so it shows on the run page without the log.
        if isinstance(e.code, str) and os.environ.get("GITHUB_ACTIONS"):
            print(f"::error::{e.code}".replace("\n", "%0A"), file=sys.stderr)
            sys.exit(1)
        raise
