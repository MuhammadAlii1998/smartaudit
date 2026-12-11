# Changelog

## 0.1.0-wip (11 Dec 2026), first commit of the MVP build (branch mvp-build)

What runs:
- Analysis core: Slither 0.11.4, Mythril 0.24.8 and Echidna 2.3.1 in separate locked-down containers (`./tools/build.sh 0.8.39`), merged and ranked report. Try: `cd services/analysis && SMARTAUDIT_SANDBOX=docker ../../.venv/bin/python -m smartaudit_analysis.golden`.
- Analysis API with in-memory jobs and quotas; contribution service with the package scanner.
- Shared React interface, web app (WebLLM chat, Gemma 4 E2B) and desktop app (Tauri 2 sidecar, llama.cpp, encrypted store): `npm run dev`.
- Learning pipeline: build_dataset, Kaggle QLoRA notebook, evaluate, release gate, publish (dry run).
- CI, release and Pages workflows; Docker Compose for the Oracle Arm VM.

Tests passing at commit time: analysis 74, contrib 24, ml 14, UI vitest 37. Not yet run: the Playwright e2e suite (needs the golden reports) and the model bake-off. The desktop app and the server images were not built on this machine (CI builds them).
