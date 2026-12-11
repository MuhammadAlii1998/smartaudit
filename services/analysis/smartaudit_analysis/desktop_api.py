"""Routes mounted only in desktop mode (127.0.0.1): encrypted store and local model management."""

from __future__ import annotations

import json
import os
import threading
import urllib.request
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .desktop import UA, DownloadState, EncryptedStore, LlamaServer, Manifest, choose_model, download_verified, total_ram_gb


class SaveBody(BaseModel):
    title: str
    record: dict
    id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9-]{1,64}$")


def make_router(data_dir: Path, store_key: str, manifest_url: str | None, llama_bin: str | None, llama_port: int = 8080) -> APIRouter:
    r = APIRouter(prefix="/api/desktop")
    store = EncryptedStore(data_dir / "store", store_key)
    models_dir = data_dir / "models"
    state = DownloadState()
    holder: dict = {"manifest": None, "server": None, "model": None}

    def manifest() -> Manifest:
        cached = data_dir / "manifest.json"
        if holder["manifest"]:
            return holder["manifest"]
        data = None
        if manifest_url:
            try:
                with urllib.request.urlopen(urllib.request.Request(manifest_url, headers=UA), timeout=20) as resp:
                    data = json.load(resp)
                cached.write_text(json.dumps(data))
            except Exception:  # noqa: BLE001 - offline: fall back to the last manifest we saw
                data = None
        if data is None and cached.exists():
            data = json.loads(cached.read_text())
        if data is None:
            raise HTTPException(503, "No model manifest yet: connect to the internet once to download the model.")
        holder["manifest"] = Manifest.parse(data)
        return holder["manifest"]

    @r.get("/store")
    def list_saved():
        return store.list()

    @r.post("/store")
    def save(body: SaveBody):
        return {"id": store.put({"title": body.title, **body.record}, rid=body.id)}

    @r.get("/store/{rid}")
    def load(rid: str):
        try:
            return store.get(rid)
        except FileNotFoundError:
            raise HTTPException(404, "Not found") from None

    @r.delete("/store/{rid}", status_code=204)
    def delete(rid: str):
        store.delete(rid)

    @r.get("/model")
    def model_status():
        ram = total_ram_gb()
        try:
            m = manifest()
            entry = choose_model(m, ram)
            present = (models_dir / entry.file).exists()
            return {
                "ram_gb": round(ram, 1), "manifest_version": m.version, "model": entry.id, "file": entry.file,
                "present": present, "download": state.__dict__,
                "server": bool(holder["server"] and holder["server"].proc and holder["server"].proc.poll() is None),
                "port": llama_port,
            }  # fmt: skip
        except HTTPException as e:
            return {"ram_gb": round(ram, 1), "error": e.detail, "download": state.__dict__}

    @r.post("/model/download", status_code=202)
    def start_download():
        m = manifest()
        entry = choose_model(m, total_ram_gb())
        if state.status == "downloading":
            return {"started": False}

        def go():
            try:
                download_verified(entry.url, models_dir / entry.file, entry.sha256, state)
                if m.adapter:
                    download_verified(m.adapter["url"], models_dir / m.adapter["file"], m.adapter["sha256"])
            except Exception:  # noqa: BLE001 - reported through state
                pass

        threading.Thread(target=go, daemon=True).start()
        return {"started": True}

    @r.post("/model/start")
    def start_server():
        if not llama_bin:
            raise HTTPException(503, "llama-server is not bundled with this build.")
        m = manifest()
        entry = choose_model(m, total_ram_gb())
        path = models_dir / entry.file
        if not path.exists():
            raise HTTPException(409, "Download the model first.")
        adapter = models_dir / m.adapter["file"] if m.adapter and (models_dir / m.adapter["file"]).exists() else None
        if holder["server"]:
            holder["server"].stop()
        holder["server"] = LlamaServer(llama_bin, path, llama_port, adapter, entry.ctx)
        holder["server"].start()
        return {"port": llama_port, "model": entry.id, "adapter": bool(adapter)}

    return r


def from_env() -> APIRouter | None:
    data = os.environ.get("SMARTAUDIT_DATA_DIR")
    key = os.environ.get("SMARTAUDIT_STORE_KEY")
    if not data or not key:
        return None
    return make_router(
        Path(data), key, os.environ.get("SMARTAUDIT_MANIFEST"), os.environ.get("SMARTAUDIT_LLAMA_BIN"),
        int(os.environ.get("SMARTAUDIT_LLAMA_PORT", "8080")),
    )  # fmt: skip
