# Changelog

## Unreleased

- **Quick audit** (new default): Mythril and Echidna run with shorter limits. On the benchmark the
  ten files took 414 s instead of 901 s and the merged report found the same cases; Mythril alone
  missed one case that Slither still finds (`benchmarks/golden/QUICK.md`). **Full audit** is one click away.
- Results appear as each tool finishes, and the merged ranking is shown (marked provisional)
  while Mythril and Echidna are still running. Slither's findings arrive in about a second.
- **AI review** tab: the local or browser model reads the contract and lists suspected issues,
  labelled "AI opinion, not verified". Items a tool confirms are marked and listed first; the merged
  report shows "AI review agrees" on those findings. It never changes the scores (D47).
- Auditing the same files again in a session shows the earlier result at once, with "Run again".
- The server runs several audits at a time when it has the CPUs and memory (`workers: auto`).

## 0.1.0 (14 Dec 2026)

First public release of the SmartAudit desktop app.

- Audit Solidity contracts on your own computer with Slither, Mythril and Echidna, each result shown
  separately and merged into one ranked report that names the tools behind each finding.
- Chat about the findings with a local model (llama.cpp), ask for a fix, and see the contract
  recompiled and re-checked with a before/after view. After the first model download it works offline.
- Reports are kept in an encrypted store on your disk. Nothing is sent anywhere except the model
  download and app updates; sharing abstract knowledge is off by default and shows you the exact package first.
- Installers for macOS (Apple Silicon and Intel), Windows 10/11 (64-bit) and Linux (AppImage, .deb,
  .rpm). Installed copies update themselves from signed GitHub Releases.
- Needs Docker Desktop, or Slither, Mythril and Echidna on your PATH, to run the analysis tools.

Known limits: the installers are not signed with a paid Apple or Windows certificate, so the first
launch shows a warning (see the release notes). The app has not yet been tested on a 16 GB laptop.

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
