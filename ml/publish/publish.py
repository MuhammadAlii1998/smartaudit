"""Publish a gated model version to the Hugging Face model hub with a versioned manifest.

    python ml/publish/publish.py --version 2026.12.1 --data ml/data/2026.12.1 \
        --repo <hf-user>/smartaudit-models --base-models ml/publish/base_models.json [--push]

Without --push it only writes manifest.json (a dry run). With --push it uploads the adapter,
the knowledge index and the manifest to `<version>/` and updates the top-level manifest.json
that the apps read. It refuses to run unless gate.json says the gate passed.
Needs `pip install huggingface_hub` and HF_TOKEN in the environment for --push.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest(version: str, data: Path, repo: str, base_models: list[dict]) -> dict:
    base_url = f"https://huggingface.co/{repo}/resolve/main/{version}"
    m: dict = {"version": version, "models": base_models, "adapter": None, "knowledge_index": None}
    adapter = data / "adapter.gguf"
    if adapter.exists():
        m["adapter"] = {"file": f"smartaudit-adapter-{version}.gguf", "url": f"{base_url}/adapter.gguf", "sha256": sha256(adapter), "size_bytes": adapter.stat().st_size}
    kb = data / "knowledge_index.json"
    if kb.exists():
        m["knowledge_index"] = {"url": f"{base_url}/knowledge_index.json", "sha256": sha256(kb)}
    return m


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--data", required=True, type=Path)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--base-models", required=True, type=Path)
    ap.add_argument("--push", action="store_true")
    ap.add_argument("--base-only", action="store_true", help="publish base models only (no adapter, no shared knowledge): no gate needed")
    a = ap.parse_args()
    a.data.mkdir(parents=True, exist_ok=True)
    if a.base_only:
        m = {"version": a.version, "models": json.loads(a.base_models.read_text()), "adapter": None, "knowledge_index": None}
    else:
        gate = a.data / "gate.json"
        if not gate.exists() or not json.loads(gate.read_text()).get("passed"):
            sys.exit("Refusing to publish: the release gate has not passed (run ml/release/gate.py).")
        m = manifest(a.version, a.data, a.repo, json.loads(a.base_models.read_text()))
    (a.data / "manifest.json").write_text(json.dumps(m, indent=2))
    print(json.dumps(m, indent=2))
    if not a.push:
        print("Dry run: nothing uploaded. Add --push to publish.")
        return
    from huggingface_hub import HfApi

    api = HfApi()
    names = ("manifest.json",) if a.base_only else ("adapter.gguf", "knowledge_index.json", "manifest.json", "dataset_card.json", "gate.json", "eval.json")
    for name in names:
        p = a.data / name
        if p.exists():
            api.upload_file(path_or_fileobj=str(p), path_in_repo=f"{a.version}/{name}", repo_id=a.repo, repo_type="model")
    api.upload_file(path_or_fileobj=str(a.data / "manifest.json"), path_in_repo="manifest.json", repo_id=a.repo, repo_type="model",
                    commit_message=f"Release {a.version}")  # fmt: skip
    print(f"Published {a.version} to https://huggingface.co/{a.repo}")


if __name__ == "__main__":
    main()
