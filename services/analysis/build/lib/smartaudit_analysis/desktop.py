"""Desktop-only parts of the sidecar: model manager, llama.cpp server, encrypted result store.

The desktop shell (apps/desktop, Tauri) starts this service with SMARTAUDIT_MODE=desktop, bound
to 127.0.0.1, and passes:
  SMARTAUDIT_DATA_DIR    app data folder (models, encrypted store)
  SMARTAUDIT_STORE_KEY   base64 32-byte key, kept by the shell in the OS keychain
  SMARTAUDIT_MANIFEST    URL of the model manifest on the Hugging Face model hub
  SMARTAUDIT_LLAMA_BIN   path of the bundled llama-server binary

Nothing here sends contract data anywhere. The only network use is downloading the manifest and
model files, which carry no user data.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import threading
import time
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

UA = {"User-Agent": "smartaudit-desktop/0.1"}


# --------------------------------------------------------------------------- model selection


@dataclass
class ModelEntry:
    id: str
    file: str
    url: str
    sha256: str
    size_bytes: int
    min_ram_gb: int
    ctx: int = 8192
    licence: str = ""


@dataclass
class Manifest:
    version: str
    models: list[ModelEntry]
    adapter: dict | None = None
    knowledge_index: dict | None = None

    @classmethod
    def parse(cls, data: dict) -> Manifest:
        return cls(
            version=data["version"],
            models=[ModelEntry(**m) for m in data["models"]],
            adapter=data.get("adapter"),
            knowledge_index=data.get("knowledge_index"),
        )


def total_ram_gb() -> float:
    try:
        if hasattr(os, "sysconf") and "SC_PHYS_PAGES" in os.sysconf_names:
            return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024**3
    except (ValueError, OSError):
        pass
    try:  # macOS
        out = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=5).stdout
        return int(out.strip()) / 1024**3
    except Exception:  # noqa: BLE001
        return 8.0


def choose_model(manifest: Manifest, ram_gb: float) -> ModelEntry:
    """The largest model whose RAM floor fits this machine (manifest order = preference)."""
    fitting = [m for m in manifest.models if m.min_ram_gb <= ram_gb + 0.5]
    if not fitting:
        return min(manifest.models, key=lambda m: m.min_ram_gb)
    return max(fitting, key=lambda m: m.min_ram_gb)


# --------------------------------------------------------------------------- downloads


@dataclass
class DownloadState:
    file: str = ""
    done: int = 0
    total: int = 0
    status: str = "idle"  # idle | downloading | verifying | ready | error
    error: str | None = None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download_verified(url: str, dest: Path, sha256: str, state: DownloadState | None = None, chunk: int = 1 << 20) -> Path:
    """Download with resume to `dest.part`, verify SHA-256, then move into place.
    A file that is already present and verifies is reused (works offline)."""
    state = state or DownloadState()
    state.file = dest.name
    if dest.exists() and sha256_file(dest) == sha256:
        state.status = "ready"
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix(dest.suffix + ".part")
    have = part.stat().st_size if part.exists() else 0
    headers = dict(UA)
    if have:
        headers["Range"] = f"bytes={have}-"
    state.status = "downloading"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
            if have and r.status != 206:  # server ignored the range: start again
                have = 0
                part.unlink(missing_ok=True)
            state.total = have + int(r.headers.get("Content-Length") or 0)
            state.done = have
            with part.open("ab") as f:
                while True:
                    buf = r.read(chunk)
                    if not buf:
                        break
                    f.write(buf)
                    state.done += len(buf)
        state.status = "verifying"
        got = sha256_file(part)
        if got != sha256:
            part.unlink(missing_ok=True)
            raise ValueError(f"checksum mismatch for {dest.name}: expected {sha256[:12]}…, got {got[:12]}…")
        part.replace(dest)
        state.status = "ready"
        return dest
    except Exception as e:
        state.status, state.error = "error", str(e)
        raise


# --------------------------------------------------------------------------- llama.cpp server


@dataclass
class LlamaServer:
    binary: str
    model: Path
    port: int = 8080
    adapter: Path | None = None
    ctx: int = 8192
    proc: subprocess.Popen | None = field(default=None, repr=False)

    def command(self) -> list[str]:
        cmd = [self.binary, "-m", str(self.model), "--host", "127.0.0.1", "--port", str(self.port),
               "-c", str(self.ctx), "--jinja", "--no-webui"]  # fmt: skip
        if self.adapter:
            cmd += ["--lora", str(self.adapter)]
        return cmd

    def start(self) -> None:
        if self.proc and self.proc.poll() is None:
            return
        self.proc = subprocess.Popen(self.command(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


# --------------------------------------------------------------------------- encrypted store


class EncryptedStore:
    """Audit results on disk, each record encrypted with AES-256-GCM.

    File names are random ids; the record (file names, contract, report, chat) is inside the
    ciphertext, so nothing about the contract is visible on disk without the key."""

    def __init__(self, root: Path, key_b64: str):
        key = base64.b64decode(key_b64)
        if len(key) != 32:
            raise ValueError("SMARTAUDIT_STORE_KEY must be 32 bytes, base64-encoded")
        self.aes = AESGCM(key)
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self.lock = threading.Lock()

    @staticmethod
    def new_key() -> str:
        return base64.b64encode(AESGCM.generate_key(bit_length=256)).decode()

    def _path(self, rid: str) -> Path:
        if not rid.replace("-", "").isalnum():
            raise ValueError("bad id")
        return self.root / f"{rid}.bin"

    def put(self, record: dict, rid: str | None = None) -> str:
        rid = rid or uuid.uuid4().hex
        nonce = os.urandom(12)
        data = json.dumps({**record, "saved_at": int(time.time())}).encode()
        blob = nonce + self.aes.encrypt(nonce, data, rid.encode())
        with self.lock:
            tmp = self._path(rid).with_suffix(".tmp")
            tmp.write_bytes(blob)
            os.chmod(tmp, 0o600)
            tmp.replace(self._path(rid))
        return rid

    def get(self, rid: str) -> dict:
        blob = self._path(rid).read_bytes()
        return json.loads(self.aes.decrypt(blob[:12], blob[12:], rid.encode()))

    def list(self) -> list[dict]:
        out = []
        for p in sorted(self.root.glob("*.bin"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                r = self.get(p.stem)
                out.append({"id": p.stem, "title": r.get("title", ""), "saved_at": r.get("saved_at")})
            except Exception:  # noqa: BLE001 - a record from another key is skipped, not fatal
                continue
        return out

    def delete(self, rid: str) -> None:
        self._path(rid).unlink(missing_ok=True)

    def wipe(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)
        self.root.mkdir(parents=True, exist_ok=True)
