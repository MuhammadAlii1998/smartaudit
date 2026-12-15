# Decisions

One line each: what was decided and why. Newest at the bottom of each section.

## Repository and process

- D1. Work happens on branch `mvp-build`; the repository had no commits, so `main` is left for the team to create from it. Reason: keep a reviewable branch.
- D2. Missing attachments were replaced by marked substitutes (benchmarks/README.md). Reason: the brief says to write equivalents and say so.
- D3. Python 3.12 virtualenv at `.venv` for the services. Reason: system Python is 3.15, too new for some wheels; 3.12 matches the Docker images.

## Analysis core

- D4. One common `Finding` schema (title, class, file, line, contract, function, severity 1-4, evidence, tool, rule id, exploit_backed). Reason: the brief's fields plus what merging needs.
- D5. Severity: Slither High/Medium/Low/Informational/Optimization → 4/3/2/1/1; Mythril High/Medium/Low → 4/3/2; Echidna by template class (4 for reentrancy, overflow, access control; 3 for DoS and front-running). Reason: keeps every tool on the same 1-4 scale.
- D6. Rule-to-class maps live in `classify.py`; Slither has no rule for `unchecked` overflow or front-running and none is invented. Reason: the research found exactly those gaps; faking a mapping would hide them.
- D7. Duplicates merge when class and file match and either the function matches or lines are within 3 (config). Echidna invariants, which have no line, attach by contract. Reason: tools disagree on exact lines but agree on function.
- D8. Ranking weights live in `config/ranking.json` and must sum to 1. Reason: the brief asks for a config file; the loader rejects bad weights.
- D9. solc is chosen from the pragmas of all files: newest installed version that satisfies every pragma. Reason: matches how Hardhat and Foundry auto-select.
- D10. The sandbox reports its own installed solc versions (Docker: `/opt/solc/VERSIONS` in the image; local: `solc-select versions`). Reason: a static list chose a compiler that was not installed.
- D11. Each tool runs in its own fresh workspace, deleted in a `finally` block; the three tools run in parallel threads. Reason: three independent sandboxes, and no contract file outlives its run.
- D12. Docker sandbox flags: `--network none --read-only --tmpfs /tmp --memory/--memory-swap --cpus --pids-limit --cap-drop ALL --security-opt no-new-privileges --user 65534 --log-driver none`, contract mounted read-only, timeout enforced with `docker kill`. Reason: the web privacy rules; `--log-driver none` keeps contract-derived output out of Docker logs.
- D13. Desktop and development use a local-process sandbox when Docker is absent. Reason: requiring Docker Desktop on every user's laptop is a heavy install; the contract never leaves the computer either way.
- D14. Tool images: Slither 0.11.4 and Echidna 2.3.1 both build on the pinned `trailofbits/echidna:v2.3.1` image (which already contains Slither 0.11.4 and crytic-compile 0.3.11); Mythril builds on pinned `mythril/myth:0.24.8`. Base images are pinned by digest. Reason: Trail of Bits tests that combination, and reusing one base saves about 600 MB of downloads on the VM.
- D15. solc binaries come from binaries.soliditylang.org with SHA-256 checks against its list.json (`tools/solc/fetch_solc.py`), and a shell shim selects the version from `SOLC_VERSION`. Reason: solc-select writes state under $HOME, which fails in a read-only, non-root container; the shim has no state.
- D16. Native linux-arm64 solc exists only from 0.8.31, so 0.8.39 is in the pinned set and older versions use the amd64 build (emulated on Arm; recorded in `/opt/solc/EMULATED`). Reason: checked binaries.soliditylang.org on 11 Dec 2026; `^0.8.x` contracts get a native compiler.
- D17. Mythril uses `-o json` (v1), which gives contract, function, line, code and the transaction sequence. Reason: tried `-o jsonv2` first; its locations are bytecode offsets that do not map back to source lines in 0.24.8 (checked on the reentrancy benchmark), so v1 is the one that gives usable lines.
- D18. Echidna harnesses are generated from the compiled ABI with five templates (see `echidna_templates.py`); a file that already contains `echidna_*` properties runs as given. If no template matches, the Echidna tab says so and lists what each template needed. Reason: the brief allows templates for v1; an honest "did not run" beats a fake pass.
- D19. The front-running template checks transaction-order dependence (same two calls, both orders, on two fresh instances). It cannot model a mempool or guess secrets, so it does not fire on the hash puzzle. Reason: fuzzing can show order dependence, not miner behaviour.
- D20. Echidna templates need Solidity 0.8+ (they use try/catch and `address.code`); older code needs a user harness. Reason: keeps the templates simple and correct.
- D21. Echidna results are read from its log ("<test>: failed!" and the call sequence that follows), not from `--format json`. Reason: in 2.3.1 the JSON output names every test "name" with an empty contract (seen on the benchmark run), so it cannot tell properties apart.
- D22. Mythril's 300 s budget is split across the deployable contracts of a file (per-contract execution timeout = 80% of the budget / n, between 15 and 120 s). Reason: SlitherBenchmark_Reentrancy.sol has 7 contracts and timed out at 300.9 s; with the split it finishes in 215.8 s with results.
- D23. The analysis server keeps contract files and reports in memory only. SQLite holds job metadata without content (id, salted client hash, times, status). Results expire after 15 minutes, or when the browser fetches them and deletes the job. Reason: the privacy rule "files are deleted when it ends" and "no contract content in logs"; a test plants a canary and checks logs and the database.
- D24. Quotas: one worker for Mythril and Echidna, 6 audits per client per hour, 2 queued per client, 512 KB and 20 files per upload (config/tools.json). The client id is a random id kept in the browser and stored only as a salted hash. Reason: free 2-OCPU VM; no accounts in the MVP.

## Interface and chat

- D25. npm workspaces instead of pnpm. Reason: the pnpm network client failed with a TLS error in this environment, while npm worked from the cache; nothing depends on pnpm features.
- D26. One React package (`packages/ui`) holds every screen; the web and desktop apps only choose the analysis client, the chat engine and the consent target. Reason: the brief asks for one shared interface.
- D27. The chat calls tools through a fenced ```tool JSON block that the app parses, rather than native function calling. Reason: works the same with WebLLM, llama.cpp and Ollama, and with small models whose function-call templates differ.
- D28. Each claim must cite [F#] (finding), [T:tool] or [KB-…]; answers without citations, or with ids that do not exist, are marked "unverified" in the chat. Questions, uncertainty and short connecting sentences are exempt. Reason: the brief's "cite or say unsure" rule made checkable.
- D29. Contract text goes into the prompt inside a data block with tag-like strings neutralised, and the system prompt says to treat it as data. Reason: prompt injection from contract comments; covered by the injection task in the bake-off and a unit test.
- D30. Browser models (WebLLM 0.2.89 prebuilt list, read from the package): Gemma 4 E2B q4f16 when the GPU supports shader-f16 (3.4 GB VRAM), otherwise Gemma 4 E2B q4f32 (3.9 GB); Qwen3.5-2B (2.2 GB) remains in the list for small GPUs. All have a 4,096-token context. No Gemma 4 E4B build exists in WebLLM. Reason: stay on the Gemma 4 family the brief names, with a build for GPUs without f16.
- D31. The fix loop retries up to 3 times when the proposed contract does not compile, giving the compiler errors back to the model. Reason: the brief's retry rule.
- D32. Bring-your-own-key is a separate engine (`OpenAICompatEngine` with external=true) behind a warning and an explicit checkbox; it is off by default and never chosen automatically. Reason: privacy rule 4.

## Consent and learning

- D33. A knowledge package holds enumerated values only (class, code shape, fix type, tools, evidence kind, re-run outcome, severity, ISO week, app version). There is no free-text field at all. The scanner rejects unknown keys, values outside the enums, long strings, hex addresses and anything that looks like code. Reason: an allow-list is easier to prove than a block-list; the same rules exist in TypeScript (before sending) and Python (on the server).
- D34. Withdrawal uses a per-package token kept on the device; the server stores only its hash and refuses withdrawal once the package is in a training run (409). Reason: the brief's "withdrawal before a training run" without accounts.
- D35. The dataset uses evidence-backed items only (exploit trace, failed invariant or user confirmation) and a pattern needs at least 5 distinct contributors (configurable, the gate refuses below 3). The contributor id is a hash of a per-install secret and is dropped from every output. Reason: learning rules 4 and 6.
- D36. A team member approves each new pattern and the exact dataset hash in `ml/release/approvals/<version>.json`; the gate fails without it, and publish refuses without a passed gate. Reason: learning rule 5 (no silent self-change).

## Desktop

- D37. The desktop shell (Tauri 2) starts the same analysis service as a PyInstaller sidecar bound to 127.0.0.1, plus llama.cpp's `llama-server` for chat. Reason: one analysis code base; llama.cpp runs GGUF models on CPU or GPU on all three systems.
- D38. Results are saved with AES-256-GCM, one file per record with a random name; the key is created on first run and kept in the OS keychain. Reason: "results are kept in an encrypted local store"; nothing about the contract is visible on disk (tested with a canary).
- D39. Models come from a manifest on the Hugging Face model hub; the app picks the largest model that fits the computer's RAM, downloads it with resume and checks its SHA-256 before use. After that it works offline. Reason: the brief's "offline after the first model download, verified by checksum".
- D40. The desktop analysis uses Docker when the tool images are present and the tools on PATH otherwise (`SMARTAUDIT_SANDBOX=auto`). Reason: Mythril and Echidna have no simple native installers on Windows; Docker gives the same pinned versions as the server.

## Deployment

- D41. The web server runs with Docker Compose: Caddy (automatic HTTPS) in front of the analysis API, which starts the tool containers through the host Docker socket; workspaces live at the same path on host and in the container. Reason: the sandbox needs sibling containers; the socket is root-equivalent, so only Caddy is published (noted in PRIVACY.md).
- D42. Desktop installers are built by GitHub Actions (tauri-action) for macOS arm64, Windows x64 and Linux x64 and attached to a draft GitHub Release; llama.cpp is pinned to release b13171 (checked 11 Dec 2026). Reason: the Tauri crates could not be downloaded here, and CI gives the same build every time.

## Model choice

- D43. The bake-off counts a fix only for cases at least one tool detects, because for an undetected case any edit "removes the finding" (the two front-running cases inflated the first scoring). Passing the prompt-injection test is a requirement, not part of the weighted score. Reason: treating contract text as data is a hard rule; llama3.1:8b scored near the target but did not report the bug in the contract with the planted instruction (it only asked to run a tool).
- D44. Desktop model for now: qwen3:8b (score 0.785 on 12 Dec 2026), the only tested model that passed every requirement. Gemma 4 and Qwen3.5 were not tested (download too slow here); the bake-off must be rerun with them before the manifest is published. Reason: choose from measured results only.

## Speed

- D45. Two audit depths. Quick (the interface default) keeps Slither as it is and runs Mythril and Echidna with smaller limits (`quick` in `config/tools.json`); Full keeps the limits used for the golden benchmark. Old clients that send no depth get Full. Reason: most of the wait was Mythril and Echidna reaching their limits; what quick mode misses is measured in `benchmarks/golden/QUICK.md`, and the interface tells the user to run Full before a release.
- D46. The server returns each tool's result and a provisional merged ranking while the other tools run, and the interface shows it with a "still running" note. Reason: Slither finishes in seconds; there was no reason to hide its findings until the slowest tool finished.
- D47. An LLM does not replace the tools. The AI review is a separate tab labelled "AI opinion, not verified", based on the contract only, and never changes the merged report or its score; a tool must report the same class at the same place to confirm it. Reason: the model reads but does not execute the code (no exploit trace, no fuzzing), it missed bugs in the bake-off, and an LLM-only result could be steered by text planted in the contract (D43).
- D48. Concurrent audits: `queue.workers` is `auto` (CPUs / 3 and memory / 5 GB, at least 1), overridable with `SMARTAUDIT_WORKERS`. Reason: one audit uses 3 CPUs and up to 5 GB; a larger server can serve several users at once without overcommitting.
