# SmartAudit MVP plan

SmartAudit audits Solidity contracts with Slither, Mythril and Echidna, explains the findings in a
chat with a local model, proposes a fix and re-checks it. It comes as a web app and a desktop app
that share one interface. Private contracts stay local; only consented, abstract knowledge is shared.

## Milestones

Each milestone ends with something that runs. Status is updated as work lands; see CHANGELOG.md.

| # | Milestone | Done when | Status |
|---|-----------|-----------|--------|
| 1 | Analysis core: tool images, solc selection, sandboxed runners, common schema | Benchmark contracts give the expected findings; each tool's result shown separately | Done: real runs on all benchmark files |
| 2 | Merge and rank | One ranked report per contract, with the tools behind each item | Done: 14 of 16 cases in the merged report |
| 3 | Model bake-off | A model and size chosen per device class, scores recorded | Done on local models: qwen3:8b chosen (0.785); Gemma 4 and Qwen3.5 not run (download too slow), see OPEN_QUESTIONS 8 |
| 4 | Chat and fixes | Updated contract compiles, tools re-run, before/after shown | Done: tested in vitest and e2e with a scripted model; with real models in the bake-off |
| 5 | Web app | Audit in the browser; server keeps nothing after the run | Done locally: e2e passes; not deployed (needs your accounts) |
| 6 | Desktop app | Full audit and chat offline on a 16 GB laptop | Release pipeline ready for v0.1.0 (macOS arm64 and Intel, Windows, Linux; direct-download names, checksums, signed updates); not run on a 16 GB laptop yet |
| 7 | Consent and sharing | Package passes the scanner; a package with code is rejected | Done: scanner tests with planted canaries, both sides |
| 8 | Learning loop | Adapter built from consented packages, gated, delivered | Pipeline and gate tested on synthetic runs; no real training run yet (no contributions) |
| 9 | Hardening and documentation | Leakage, sandbox and rate-limit tests pass; open decisions closed | Leakage, sandbox and rate-limit tests pass; open items in OPEN_QUESTIONS.md |

## Build environment (11 Dec 2026)

- Built on an Apple Silicon Mac with Docker Desktop, Node, Rust and Python 3.12; Slither was the
  only tool installed natively, so Mythril and Echidna run from the pinned Docker images.
- A very slow network during the build shaped several choices (below): large models could not be
  downloaded, so the bake-off ran on the local models available.
- Of the files to attach, only `FrontRunningGasLab.sol` was available. The slither_lab folder,
  SlitherBenchmark_Reentrancy.sol, Echidna_BenchmarkTest.sol, EscrowContract.sol, the architecture
  plan and the progress report were not. Substitutes were written and are marked `SUBSTITUTE` in
  their header; see benchmarks/README.md.

## Risks

| Risk | Effect | Mitigation |
|------|--------|------------|
| Substitute benchmark files differ from the team's | Golden results differ from the research findings (e.g. Slither catches all 5 substitute reentrancy cases, while the team's Slither missed cross-contract and read-only cases) | Drop the originals into `benchmarks/contracts/`, rerun `make golden`, review the diff |
| solc has native linux-arm64 builds only from 0.8.31 | Older compilers need amd64 emulation on an Arm server | `fetch_solc.py` records emulated versions; DEPLOY.md installs qemu binfmt on the VM; `^0.8.x` contracts use native 0.8.39 |
| Oracle Always Free Arm allowance reported as cut to 2 OCPU / 12 GB in mid-2026 | Fewer concurrent Mythril/Echidna runs | One heavy-tool worker, per-user quotas, documented fallback hosts |
| Mythril is slow and memory-hungry | Timeouts on the free VM | Execution timeout and depth limit in config; the tab shows a clear timeout state |
| Echidna needs a harness | No result for contracts no template matches | Five ABI-driven templates; user-supplied harnesses run as given; the tab lists templates tried |
| Very slow network during the build session | Large models (Gemma 4 E4B is 9.5 GB in Ollama) could not be downloaded | Bake-off ran on the models present; script accepts any Ollama or llama.cpp model for a rerun |
| Browser model needs WebGPU | Chat unavailable on some devices | Feature detection and a clear message; analysis still works |
| Free tiers change | Deployment breaks | Containers and static files only; every free-tier assumption flagged in DEPLOY.md |
| Knowledge packages could leak code | Privacy breach | Allow-list schema, scanner with planted-canary tests, human approval before training |
