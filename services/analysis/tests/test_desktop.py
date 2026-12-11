"""Desktop sidecar: model choice by RAM, verified downloads with resume, encrypted store."""

import base64
import hashlib
import http.server
import threading
from functools import partial
from pathlib import Path

import pytest

from smartaudit_analysis.desktop import EncryptedStore, LlamaServer, Manifest, choose_model, download_verified

MANIFEST = {
    "version": "2026.12.0",
    "models": [
        {"id": "gemma4-e4b-q4", "file": "e4b.gguf", "url": "x", "sha256": "0" * 64, "size_bytes": 1, "min_ram_gb": 8},
        {"id": "gemma4-12b-q4", "file": "12b.gguf", "url": "x", "sha256": "0" * 64, "size_bytes": 1, "min_ram_gb": 16},
        {"id": "qwen3.8-27b-q4", "file": "27b.gguf", "url": "x", "sha256": "0" * 64, "size_bytes": 1, "min_ram_gb": 24},
    ],
}


@pytest.mark.parametrize("ram,expected", [(8, "gemma4-e4b-q4"), (15.6, "gemma4-12b-q4"), (16, "gemma4-12b-q4"), (32, "qwen3.8-27b-q4"), (4, "gemma4-e4b-q4")])
def test_model_by_ram(ram, expected):
    assert choose_model(Manifest.parse(MANIFEST), ram).id == expected


@pytest.fixture
def server(tmp_path):
    payload = b"GGUF" + bytes(range(256)) * 400
    (tmp_path / "srv").mkdir()
    (tmp_path / "srv" / "m.gguf").write_bytes(payload)
    handler = partial(http.server.SimpleHTTPRequestHandler, directory=str(tmp_path / "srv"))
    handler.log_message = lambda *a, **k: None
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/m.gguf", payload
    httpd.shutdown()


def test_download_verifies_checksum(tmp_path, server):
    url, payload = server
    good = hashlib.sha256(payload).hexdigest()
    dest = download_verified(url, tmp_path / "models" / "m.gguf", good)
    assert dest.read_bytes() == payload
    # second call is offline-safe: the verified file is reused without a request
    assert download_verified("http://127.0.0.1:9/unreachable", dest, good) == dest


def test_download_rejects_bad_checksum(tmp_path, server):
    url, _ = server
    with pytest.raises(ValueError, match="checksum mismatch"):
        download_verified(url, tmp_path / "m.gguf", "f" * 64)
    assert not (tmp_path / "m.gguf").exists()
    assert not (tmp_path / "m.gguf.part").exists()


def test_store_round_trip_and_nothing_readable_on_disk(tmp_path):
    key = EncryptedStore.new_key()
    s = EncryptedStore(tmp_path / "store", key)
    canary = "CANARY_desktop_store_55"
    rid = s.put({"title": f"{canary}.sol", "files": [{"path": f"{canary}.sol", "content": f"contract {canary} {{}}"}]})
    assert s.get(rid)["files"][0]["content"] == f"contract {canary} {{}}"
    assert s.list()[0]["id"] == rid
    for p in (tmp_path / "store").iterdir():
        assert canary.encode() not in p.read_bytes()
        assert canary not in p.name
    # a different key cannot read it
    other = EncryptedStore(tmp_path / "store", EncryptedStore.new_key())
    with pytest.raises(Exception):
        other.get(rid)
    assert other.list() == []
    s.delete(rid)
    assert s.list() == []


def test_store_rejects_bad_key_and_ids(tmp_path):
    with pytest.raises(ValueError):
        EncryptedStore(tmp_path, base64.b64encode(b"short").decode())
    s = EncryptedStore(tmp_path / "s", EncryptedStore.new_key())
    with pytest.raises(ValueError):
        s.get("../../etc/passwd")


def test_llama_server_binds_localhost_only(tmp_path):
    cmd = LlamaServer("llama-server", Path("/m.gguf"), 8099, Path("/a.gguf")).command()
    assert cmd[cmd.index("--host") + 1] == "127.0.0.1"
    assert "--lora" in cmd
