"""Download pinned solc releases from binaries.soliditylang.org and verify their SHA-256.

Usage: python fetch_solc.py --dest /opt/solc [--cache DIR] [--releases releases.json] 0.8.26 0.7.6 ...

Paths and SHA-256 sums are pinned in releases.json (generated from the official list.json files),
so a build never trusts whatever the server returns on the day.

On linux/arm64, solc publishes native builds only from 0.8.31. Older versions fall back to the
static linux-amd64 build, which needs amd64 emulation (qemu binfmt) on an Arm host; this script
records that in /opt/solc/EMULATED so the service can report it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import sys
import urllib.request
from pathlib import Path

BASE = "https://binaries.soliditylang.org"


def vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def platform_for(version: str) -> str:
    arm = platform.machine().lower() in ("aarch64", "arm64")
    if arm and vtuple(version) >= (0, 8, 31):
        return "linux-arm64"
    return "linux-amd64"


UA = {"User-Agent": "smartaudit-build/0.1"}


def build_info(releases: dict, plat: str, version: str) -> dict:
    try:
        return releases[version][plat]
    except KeyError:
        raise SystemExit(f"solc {version} for {plat} is not pinned in releases.json") from None


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", required=True)
    ap.add_argument("--cache", default=None, help="directory of already-downloaded solc-<version>-<platform> files")
    ap.add_argument("--releases", default=str(Path(__file__).with_name("releases.json")))
    ap.add_argument("versions", nargs="+")
    a = ap.parse_args()
    releases = json.loads(Path(a.releases).read_text())
    dest = Path(a.dest)
    dest.mkdir(parents=True, exist_ok=True)
    emulated = []
    for v in a.versions:
        plat = platform_for(v)
        info = build_info(releases, plat, v)
        want = info["sha256"]
        out = dest / f"solc-{v}"
        cached = Path(a.cache) / f"solc-{v}-{plat}" if a.cache else None
        if cached and cached.exists() and sha256(cached) == want:
            shutil.copyfile(cached, out)
            print(f"solc {v} ({plat}) from cache")
        else:
            url = f"{BASE}/{plat}/{info['path']}"
            print(f"downloading solc {v} ({plat}) from {url}", flush=True)
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=1800) as r, out.open("wb") as f:
                shutil.copyfileobj(r, f)
        got = sha256(out)
        if got != want:
            out.unlink()
            sys.exit(f"checksum mismatch for solc {v}: {got} != {want}")
        os.chmod(out, 0o755)
        if plat == "linux-amd64" and platform.machine().lower() in ("aarch64", "arm64"):
            emulated.append(v)
    (dest / "VERSIONS").write_text("\n".join(a.versions) + "\n")
    (dest / "DEFAULT").write_text(sorted(a.versions, key=vtuple)[-1] + "\n")
    (dest / "EMULATED").write_text("\n".join(emulated) + ("\n" if emulated else ""))


if __name__ == "__main__":
    main()
