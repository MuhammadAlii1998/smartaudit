# Privacy

SmartAudit is built so that a private contract stays private. This page lists each privacy rule,
how the code enforces it, and the automated test that checks it. If a rule and the code disagree,
the code is wrong: please open an issue.

## What leaves your computer

| Data | Desktop app | Web app |
|------|-------------|---------|
| Contract files | Never | Sent to the SmartAudit server only to run the three tools, then deleted |
| Findings, reports | Never (saved encrypted on your disk) | Held in the server's memory until your browser fetches them (15 min at most), then deleted |
| Chat messages | Never (local model) | Never (the model runs in your browser) |
| Your fine-tuned adapter and chat history | Never | Never |
| File names | Never | Sent with the contract, deleted with it |
| Knowledge package | Only if you turn sharing on, review it and press Send | Same |
| Model downloads | Downloaded from Hugging Face once; the request contains no user data | The browser downloads the model from Hugging Face; same |

## The rules and how they are enforced

### 1. Nothing is sent to a third party except inside an approved knowledge package

- The web app talks to two hosts only: the analysis API and, if you share, the contribution
  service. Its Content-Security-Policy is generated at build time with those two exact hosts
  (`apps/web/vite.config.ts` writes `_headers`); the browser blocks every other connection except
  the model download (Hugging Face and the WebLLM code on GitHub).
- The chat model runs in the browser (WebLLM) or on your computer (llama.cpp on 127.0.0.1). The
  app refuses a "local" engine whose address is not 127.0.0.1 or localhost.
- A knowledge package holds only values chosen from fixed lists (class, code shape, fix type,
  tools, evidence kind, re-run outcome, severity, week, app version). It has no free-text field.
  The same scanner runs in the app before you send it and on the server when it arrives, and it
  rejects unknown fields, values outside the lists, long strings, hex addresses, and anything that
  looks like code or an identifier.

Tests:
- `apps/web/e2e/audit.spec.ts`: "the contract goes only to the analysis service, and chat text
  goes nowhere" (records every request the page makes, and plants canary strings in the contract,
  the question and the model's answer), and "sharing is off by default and the package carries no
  contract text".
- `packages/ui/test/consent.test.ts`: "never carries contract text", plus the planted-content
  cases (code, identifiers, addresses, comments, chat text, extra fields, long strings).
- `services/contrib/tests/test_contrib.py`: `test_planted_content_rejected`,
  `test_rejected_package_not_stored`, `test_ts_and_python_scanners_agree_on_vocabulary`.
- `packages/ui/test/assistant.test.ts`: "refuses a 'local' engine that points off the machine".

### 2. Desktop: everything runs on your computer, offline after the first model download

- The analysis service runs as a sidecar bound to 127.0.0.1, and llama-server binds to 127.0.0.1
  too. The tools run in Docker, if you have it, or as local programs.
- The model file is checked against the SHA-256 in the manifest before it is used. Once present,
  it is reused without any network request.
- Results are stored with AES-256-GCM, one file per record with a random name. The key is created
  on first run and kept in the operating system's keychain (macOS Keychain, Windows Credential
  Manager, Secret Service on Linux).

Tests (`services/analysis/tests/test_desktop.py`): `test_store_round_trip_and_nothing_readable_on_disk`
(plants a canary and searches the raw files), `test_download_verifies_checksum` (includes the
offline reuse), `test_download_rejects_bad_checksum`, `test_llama_server_binds_localhost_only`.

### 3. Web: the contract reaches the server only for the sandbox run

- Each tool runs in its own container: `--network none`, read-only root filesystem, the contract
  mounted read-only, memory, CPU, process and time limits, all capabilities dropped,
  `no-new-privileges`, an unprivileged user, and `--log-driver none`.
- The workspace folder is deleted in a `finally` block, even if the tool crashes.
- Contract files and reports live in the server's memory only. The SQLite database holds job
  metadata without content: id, a salted hash of the random browser id, times, status and duration.
  The browser deletes the job as soon as it has the report; unread results expire after 15 minutes.
- The access log records method, route, status and time. There are no bodies, query strings or file names.
  The reverse proxy (Caddy) does not log request bodies.
- The upload screen states this before you submit (`GET /api/info` returns the notice).

Tests:
- `services/analysis/tests/test_sandbox.py`: `test_docker_command_has_isolation_flags`,
  `test_workspace_is_deleted_even_on_error`, `test_workspace_rejects_escaping_paths`, and with
  Docker: `test_container_has_no_network`, `test_container_root_fs_and_mount_are_read_only`,
  `test_container_memory_limit`, `test_container_timeout_is_enforced`,
  `test_container_runs_unprivileged`. These last five start real containers.
- `services/analysis/tests/test_api.py`: `test_contract_text_never_logged_and_dropped_after_run`
  (plants a canary and checks captured logs and the memory held after the run),
  `test_sqlite_holds_no_content`, `test_other_client_cannot_read`, `test_info_has_privacy_notice`.

### 4. No external model API for private contracts by default

The only external option is "bring your own key" in the chat panel. It is off by default, shows a
warning that the contract and chat will be sent to the provider you name, and needs a checkbox
before it can be used. It is never chosen automatically.

### 5. Your own adapter and chat history never leave the device

The AI review uses the same model as the chat: the browser model on the web, the local model on
the desktop. If you chose an external model with your own key (rule 4), the review does not start
by itself; it waits for you to press "Send the contract to … for a review".

Reports of the current session are kept in the page's memory, so the same audit is not run twice.
They are not written to browser storage and are gone when you close the page.

The chat history is kept in memory only and is gone when you close the page or the app. No code
path sends it anywhere, and the knowledge package format cannot hold it (rule 1). Desktop audits
(files and report) are saved in the encrypted store, where you can open or delete them. Withdrawal
tokens for shared packages stay on the device (browser storage on the web, the encrypted store on
the desktop).

## Sharing (opt-in)

Sharing is off by default and is asked per contract. Before anything is sent you see the exact
JSON package. You can withdraw a package with the token kept on your device until it enters a
training run, after which the server answers 409. The service stores the package, a consent
record (action, day, consent text version) and a hash of your withdrawal token. It does not store
your IP address, user agent or any account.

Shared packages become training data only when:
- each item is backed by evidence (exploit trace, failed invariant or your confirmation);
- the pattern was reported by at least 5 independent contributors;
- a team member has approved the pattern and the exact dataset;
- the release gate has passed: leakage scans of the dataset and of the trained model, and no
  regression on the benchmark.

See `ml/` and `services/contrib/`.

## Known limits

- On the web server, the analysis API can start containers through the Docker socket, which is
  root-equivalent on the VM. Only the reverse proxy is published to the internet.
- Whoever runs the server could change the code to keep contracts. The desktop app avoids this
  trust: use it for contracts you cannot send anywhere.
- Hugging Face sees the IP address that downloads a model, as any download site would.
