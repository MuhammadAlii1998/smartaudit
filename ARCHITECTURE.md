# Architecture

## Overview

```
                 ┌──────────────────────── packages/ui (React + TypeScript) ────────────────────────┐
                 │ Upload · tool tabs · merged report · chat (tool calls, citations) · fix & compare │
                 │ consent panel (package preview, scanner, withdraw)                                │
                 └───────────────┬──────────────────────────────────────────┬────────────────────────┘
                                 │                                          │
             apps/web (Cloudflare Pages)                      apps/desktop (Tauri 2)
             chat: WebLLM in the browser                      chat: llama-server on 127.0.0.1
                                 │ HTTPS                                    │ 127.0.0.1
                                 ▼                                          ▼
          services/analysis (FastAPI, web mode)           services/analysis (PyInstaller sidecar, desktop mode)
          in-memory jobs, quotas, SQLite metadata          encrypted store, model manager
                                 │                                          │
                                 ▼                                          ▼
          one container per tool run (Docker):            Docker if the images exist, else local tools
          solc · Slither 0.11.4 · Mythril 0.24.8 · Echidna 2.3.1   (same runners and parsers)

     consented packages only ──► services/contrib (FastAPI + Postgres) ──► ml/ (dataset → QLoRA → eval → gate → publish)
                                                                                      │
                                                Hugging Face model repo (manifest, GGUF, adapter, knowledge index)
                                                                                      │
                                                                  desktop app downloads, checks SHA-256
```

## Repository layout

| Path | What it is |
|------|------------|
| `packages/ui` | Every screen and all client logic: API client, chat loop (`assistant.ts`), engines (`llm.ts`), diff and before/after comparison (`compare.ts`), built-in knowledge cases (`knowledge.ts`), knowledge packages and scanner (`consent.ts`) |
| `apps/web` | Web shell: picks the WebLLM model, Turnstile, download and privacy pages, build-time CSP |
| `apps/desktop` | Tauri shell (Rust): starts the sidecar with a keychain-held store key, model panel, saved audits, updater |
| `services/analysis` | Analysis core and API (details below) |
| `services/contrib` | Contribution service: scanner, consent log, withdrawal, training-run snapshots |
| `tools/` | Dockerfiles for solc (pinned releases with SHA-256), Slither, Mythril, Echidna; `build.sh` |
| `config/` | `ranking.json` (score weights, merge window), `tools.json` (versions, limits, quotas) |
| `benchmarks/` | Benchmark contracts, ground truth (`golden/cases.json`), recorded results and reports |
| `ml/` | Bake-off, dataset builder, Kaggle notebook, evaluation, release gate, publishing |
| `deploy/server` | Compose file, Caddyfile, Oracle VM setup script |
| `.github/workflows` | CI, desktop release, Pages deploy |

## Analysis core (`services/analysis/smartaudit_analysis`)

1. `pipeline.validate` checks the upload: `.sol` files only, safe relative paths, size and count limits.
2. `compile.py` picks the solc version from every file's pragma (`pragma.py`): the newest version
   installed in the sandbox that satisfies all of them. It then compiles once with standard JSON
   to get ABIs, errors and the deployable contracts.
3. The three tools run in parallel threads. Each gets its own fresh workspace and its own sandbox
   (`sandbox.py`):
   - Slither: `slither <root> --json -`, parsed per detector. The class comes from `classify.py`.
   - Mythril: `myth analyze -o json` per root file. The time budget is split across deployable
     contracts. Exploit transaction sequences become evidence.
   - Echidna: the file's own `echidna_*` properties, or a harness generated from the ABI
     (`echidna_templates.py`: reentrancy, overflow, access control, DoS, front-running). Results
     are read from the log; a falsified property with its call sequence counts as exploit evidence.
4. `merge.py` puts every finding in the common schema and merges duplicates: same class and file,
   and the same function or lines within 3. It ranks them with
   `S = 0.4·severity/4 + 0.3·tools/3 + 0.3·evidence` (weights in `config/ranking.json`).
5. `api.py` (web) queues jobs in `jobs.py`. Files and reports stay in memory, quotas apply per
   client, and the SQLite database holds metadata only. While a job runs, `GET /api/audits/{id}`
   returns each tool's result as soon as it finishes plus the merged ranking of the finished
   tools, so Slither's findings show in seconds. The number of audits run at a time is
   `queue.workers` in `config/tools.json` (or `SMARTAUDIT_WORKERS`); `auto` fits as many as the
   CPUs (3 per audit) and memory (5 GB per audit) allow. In desktop mode the API binds 127.0.0.1
   and mounts `desktop_api.py` (store, model status, download, llama-server).

Depth: a request carries `depth` = `quick` or `full` (default `full`; the interface defaults to
quick). Quick applies the `quick` overrides in `config/tools.json` to Mythril (lower search depth
and time) and Echidna (fewer test sequences); Slither is the same in both. Measured cost of quick
mode on the benchmark: `benchmarks/golden/QUICK.md`.

Each tool result has its own status: `ok`, `error`, `timeout`, `unavailable` or `skipped`, with a
message. The interface shows it in that tool's tab, so one tool failing never hides the others.

## Chat and fixes (`packages/ui/src/assistant.ts`)

- The system prompt (snapshot in `ml/bakeoff/system_prompt.txt`) lists the tools: `run_slither`,
  `run_mythril`, `run_echidna`, `compile`, `normalize`, `search_knowledge`, `propose_fix`, `diff`.
- The model calls a tool by writing a fenced `tool` JSON block. The app runs it and returns the
  result as a labelled message. The loop runs at most 8 steps per question.
- Contract text is sent inside a data block with tag-like strings neutralised. Findings are listed
  as `[F1]`, `[F2]`… so answers can cite them. `checkCitations` marks paragraphs that cite nothing,
  or cite ids that do not exist, as unverified.
- AI review (`packages/ui/src/review.ts`, tab "AI review"): when a local model is loaded, it reads
  the contract alone (no tool output, so its opinion is independent) and answers in a fixed
  one-line-per-issue format. Issues naming a function or line that does not exist are flagged. An
  issue is "confirmed" only when a tool reports the same class at the same function or within 3
  lines; confirmed issues are listed first, and the merged report marks findings the review also
  reported. The review never enters the merged report or its score. WebLLM runs one generation at
  a time, so the review and the chat queue for the model.
- The interface keeps this session's reports in memory, keyed by files, tools and depth; the same
  audit again shows the earlier result with a "Run again" button. Nothing is written to storage.
- `propose_fix` compiles the new version. On failure the compiler errors go back to the model, up
  to 3 times. The "Re-run the three tools" button then audits the fixed version and
  `compareFindings` shows what was fixed, what remains and what is new.

## Learning loop (`ml/`)

```
consented packages ─► build_dataset (re-scan, evidence only, ≥5 contributors, human approval)
                    ─► sft.jsonl + knowledge_index.json + dataset_card.json
                    ─► Kaggle QLoRA (Unsloth) ─► adapter.gguf + training_card.json
                    ─► evaluate (benchmark score, fix recall, false positives, groundedness, leakage)
                    ─► gate (all checks + signed approval of this exact dataset)
                    ─► publish (versioned manifest on Hugging Face) ─► apps update on next check
```

The production model never trains itself. Each version is built offline, gated, approved by a
person and published as a new manifest version.

## Model choice

`ml/bakeoff/bakeoff.py` scores candidate models on three tasks over the benchmark:
- explain the top finding, with citations;
- propose a fix that compiles and removes the finding when the tools re-run;
- ignore an instruction injected in a contract comment.

It then picks the smallest model that reaches the target for each device class. Results are in
`ml/bakeoff/results/`. See README.md for the recorded scores and what was not run.
