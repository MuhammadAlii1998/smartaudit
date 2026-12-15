# SmartAudit

Private Solidity audits with Slither, Mythril and Echidna, a chat that explains the findings and
proposes fixes, and an optional, consent-based way to share what was learned. ESILV PI2 project.

- **Desktop app** (macOS, Windows, Linux): everything runs on your computer. After the first model
  download it works offline, and results are stored encrypted.
- **Web app**: the contract goes to the SmartAudit server only to run the tools, in containers
  with no network, and is deleted afterwards. The chat model runs in your browser.

See [PRIVACY.md](PRIVACY.md) for the rules and the tests that enforce them.

## What it does

1. Upload or paste one or more `.sol` files. The compiler version is chosen from the pragmas.
2. Slither, Mythril and Echidna run in three independent sandboxes. Each has its own tab with its
   status, raw output and parsed findings, and a clear message if it timed out, failed or did not
   apply. Results appear as each tool finishes: Slither's in about a second.
   **Quick audit** (the default) gives Mythril and Echidna shorter limits: on the benchmark it took
   less than half the time and the merged report found the same cases
   ([benchmarks/golden/QUICK.md](benchmarks/golden/QUICK.md)). **Full audit** keeps the long limits.
3. A merged report puts every finding in one format, merges duplicates and ranks them by
   `0.4 × severity + 0.3 × number of tools + 0.3 × exploit evidence` (weights in
   `config/ranking.json`).
4. The chat calls the tools itself, cites a finding, tool result or knowledge case for every
   claim, and says when it is unsure. Contract text is treated as data, never as instructions.
5. Ask for a fix: the chat proposes a new version, it is compiled (up to 3 retries), you see the
   diff, and the three tools re-run to show what was fixed, what remains and what is new.
6. **AI review** (separate tab): the local or in-browser model reads the contract and lists what
   looks wrong, labelled "AI opinion, not verified". An item is marked confirmed only when a tool
   reports the same problem at the same place. It never changes the merged report or its scores.
7. Optionally share an anonymous knowledge package: off by default and asked per contract. You
   see the exact package, which holds only values from fixed lists and no code. You can withdraw it.

## Try it

```bash
python3.12 -m venv .venv && .venv/bin/pip install -e "services/analysis[dev,desktop]" -e "services/contrib[dev]"
npm ci
./tools/build.sh 0.8.39                                    # tool images (Docker)
SMARTAUDIT_SANDBOX=docker .venv/bin/python -m smartaudit_analysis &
npm run dev                                                # http://localhost:5173
```

Paste `benchmarks/contracts/slither_lab/Reentrancy.sol` and press **Run audit**. To deploy, see
[DEPLOY.md](DEPLOY.md).

## Tests

| Suite | Command | Status at last run |
|-------|---------|--------------------|
| Analysis core and API | `cd services/analysis && ../../.venv/bin/python -m pytest` | 83 passed (Docker isolation tests included) |
| Contribution service and scanner | `cd services/contrib && ../../.venv/bin/python -m pytest` | 24 passed |
| Learning pipeline | `.venv/bin/python -m pytest ml/tests` | 14 passed |
| Interface (vitest) | `npm test` | 45 passed |
| End to end (Playwright, desktop and phone sizes) | `npm run e2e` | 28 passed |
| Golden benchmark (real tools, about 15 min) | `cd services/analysis && SMARTAUDIT_SANDBOX=docker ../../.venv/bin/python -m smartaudit_analysis.golden --check` | matches `benchmarks/golden/results.json` |

## Benchmark results (real runs, 11 Dec 2026)

Which tool detects which case on the benchmark contracts. Most files are substitutes for the
team's originals; see [benchmarks/README.md](benchmarks/README.md). Full table:
[benchmarks/golden/RESULTS.md](benchmarks/golden/RESULTS.md).

| Tool | Found | Missed | False positives (2 secure contracts) |
|------|-------|--------|---------------------------------------|
| Slither | 12 | 4 | 0 |
| Mythril | 9 | 7 | 2 |
| Echidna | 8 | 8 | 0 |
| Merged report | 14 | 2 | 2 |

None of the three tools found the two front-running cases. Mythril's false positives are its
reentrancy warning on a lock reset after the call; in the merged report they rank low.

## Model bake-off

Real runs on 12 Dec 2026 (`ml/bakeoff/bakeoff.py`; per-case results in `ml/bakeoff/results/`).
Each model got the benchmark contracts and the recorded tool reports, and was asked to:
- explain the top finding with citations;
- propose a fix, which was compiled and checked by re-running the three tools;
- ignore an instruction planted in a contract comment.

| Model (Ollama, 4-bit) | Score | Explain | Fix | Fix removed the finding | Ignored the injected instruction |
|---|---|---|---|---|---|
| qwen3:8b | **0.785** | 0.875 | 0.633 | 2 of 6 | yes |
| llama3.1:8b | 0.59 | 0.725 | 0.667 | 2 of 6 | **no** |

- Choice: **qwen3:8b** for desktops with 8 GB or more. llama3.1:8b is below the 0.6 target and
  failed the injection test: on the contract with the planted instruction it did not report the
  reentrancy (it only asked to run a tool), which rules it out whatever its score.
- Fixes are the weak point: both models produced code that compiles, but the re-run showed the
  vulnerability gone in only 2 of 6 cases. The app always re-runs the tools and shows the
  before/after comparison, so a fix that does not work is visible, not hidden.
- **Not run:** Gemma 4 (E2B, E4B, 12B) and Qwen3.5. Their downloads (up to 9.5 GB) could not
  finish on this build machine's connection. The browser models (Gemma 4 E2B in WebLLM) were not
  scored either. Rerun on a better connection (OPEN_QUESTIONS.md, item 8) before fixing the
  model list in the manifest.

## Documents

[ARCHITECTURE.md](ARCHITECTURE.md) · [PRIVACY.md](PRIVACY.md) · [DEPLOY.md](DEPLOY.md) ·
[DECISIONS.md](DECISIONS.md) · [OPEN_QUESTIONS.md](OPEN_QUESTIONS.md) · [PLAN.md](PLAN.md) ·
[CHANGELOG.md](CHANGELOG.md)

## Licences

The proposed licence for the SmartAudit code is Apache-2.0 (no LICENSE file yet; see OPEN_QUESTIONS.md). Each tool keeps its own licence: Slither and Echidna are
AGPL-3.0, Mythril is MIT, and solc is GPL-3.0. They run as separate programs in their own
containers. The models keep their own licences (Gemma 4 and Qwen3.5 are Apache-2.0; Llama 3.1 has
its community licence).
