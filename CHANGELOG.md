# Changelog

## 0.1.0-wip.3 (12 Dec 2026)

- Model bake-off run on the two local models: qwen3:8b 0.785 (passes the injection test),
  llama3.1:8b 0.59 (fails it). Fixes removed the vulnerability in 2 of 6 detected cases for both.
  Scoring now ignores fixes for cases no tool detects and requires the injection test (D43). Try:
  `.venv/bin/python ml/bakeoff/bakeoff.py --rescore`.

## 0.1.0-wip.2 (12 Dec 2026)

- Golden benchmark recorded with all three tools (`benchmarks/golden/RESULTS.md`): the merged report
  finds 14 of 16 vulnerable cases; Mythril gives a false positive on both secure contracts (its
  reentrancy warning on a lock reset after the call). Reports saved for tests and training examples.
  Regression test: `SMARTAUDIT_SLOW=1 pytest tests/test_golden.py` (about 15 min).
- Playwright end-to-end tests: 14 passed (7 flows × desktop and phone sizes), using recorded
  reports and a scripted model. Try: `npm run e2e`.
- Fixed: on phones the chat panel overlapped the page (sticky column, table wider than the
  screen); React effects returned the Promise from `scrollIntoView` in recent Chromium.
- Curated training examples from the benchmark (`ml/dataset/make_curated.py`): explanations of
  known vulnerable cases only, "not sure" answers for single-tool findings, one injection case.
- `publish.py --base-only` publishes the first manifest without an adapter; DEPLOY.md,
  ARCHITECTURE.md, README.md and OPEN_QUESTIONS.md written.

## 0.1.0-wip (11 Dec 2026), first commit of the MVP build (branch mvp-build)

What runs:
- Analysis core: Slither 0.11.4, Mythril 0.24.8 and Echidna 2.3.1 in separate locked-down containers (`./tools/build.sh 0.8.39`), merged and ranked report. Try: `cd services/analysis && SMARTAUDIT_SANDBOX=docker ../../.venv/bin/python -m smartaudit_analysis.golden`.
- Analysis API with in-memory jobs and quotas; contribution service with the package scanner.
- Shared React interface, web app (WebLLM chat, Gemma 4 E2B) and desktop app (Tauri 2 sidecar, llama.cpp, encrypted store): `npm run dev`.
- Learning pipeline: build_dataset, Kaggle QLoRA notebook, evaluate, release gate, publish (dry run).
- CI, release and Pages workflows; Docker Compose for the Oracle Arm VM.

Tests passing at commit time: analysis 74, contrib 24, ml 14, UI vitest 37. Not yet run: the Playwright e2e suite (needs the golden reports) and the model bake-off. The desktop app and the server images were not built on this machine (CI builds them).
