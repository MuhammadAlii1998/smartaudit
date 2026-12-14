# Deploying SmartAudit

Everything here uses free tiers, and you create every account yourself; no script here creates one for
you. Steps marked **FREE TIER** depend on a provider's free offer, which can change without
notice. Check the provider's page before you rely on it. The section "If a free tier changes"
lists a fallback for each.

What you will end up with:

| Part | Where | Cost |
|------|-------|------|
| Web app (static files) | Cloudflare Pages | free |
| Analysis server (API + tool containers) | Oracle Cloud Always Free Arm VM | free |
| Contribution service | same VM (compose profile) or any free container host | free |
| Contribution database | Neon or Supabase free Postgres | free |
| Desktop installers and updates | GitHub Releases | free for public repositories |
| Models, adapters, knowledge index | Hugging Face model repository | free |
| Training | Kaggle notebook with a free GPU | free |

## 0. Before you start

- A GitHub account, with this repository pushed to it (public, so Actions and Releases are free).
- On your computer: git, Node 22+, Python 3.12, Docker (only to test locally).
- Replace the placeholders, then commit:
  - `apps/desktop/src-tauri/tauri.conf.json`: `contrib.smartaudit.example` in the CSP. (The updater
    `pubkey` is already set; see step 6.)
  - `apps/desktop/src-tauri/src/lib.rs`: `MANIFEST_URL` (step 7) and `CONTRIB_BASE` (step 3).

## 1. Run it locally first (10 minutes)

```bash
python3.12 -m venv .venv && .venv/bin/pip install -e "services/analysis[dev,desktop]" -e "services/contrib[dev]"
npm ci
./tools/build.sh 0.8.39                     # builds the four tool images (first time: a few GB of downloads)
SMARTAUDIT_SANDBOX=docker SMARTAUDIT_DB=:memory: .venv/bin/python -m smartaudit_analysis &   # API on :8787 (the default database path is for the server)
.venv/bin/python -m smartaudit_contrib.app &                          # contributions on :8788
npm run dev                                  # web app on http://localhost:5173
```

Paste `benchmarks/contracts/slither_lab/Reentrancy.sol` and press "Run audit". The three tool tabs
should fill in within about 30 seconds.

## 2. Analysis server on Oracle Cloud (about 1 hour)

**FREE TIER**: Oracle "Always Free" Ampere A1 (Arm). Several reports in mid-2026 say the allowance
went from 4 OCPU / 24 GB to 2 OCPU / 12 GB for new accounts; Oracle's own page may lag behind.
SmartAudit is configured for 2 OCPU / 12 GB: one worker for Mythril and Echidna
(`config/tools.json`). Oracle asks for a credit card at sign-up and may reclaim idle Always Free
instances (low CPU use for 7 days), so keep the weekly CI golden run, or a cron job, pointed at it.
Arm capacity is often "out of stock" in popular regions: retry, or pick another home region when
you sign up (it cannot be changed later).

1. Create an Oracle Cloud account and choose a home region.
2. Create an instance: shape VM.Standard.A1.Flex (2 OCPU, 12 GB), image Ubuntu 24.04, a 100 GB boot
   volume (the free allowance is 200 GB in total), and your SSH key.
3. In the VCN's security list, add ingress rules for TCP 80 and 443 from 0.0.0.0/0.
4. Point two DNS names at the instance's public IP (A records), for example `api.yourdomain` and
   `contrib.yourdomain`. No domain? A free DuckDNS name works. **FREE TIER**: DuckDNS.
5. On the VM:
   ```bash
   git clone https://github.com/<you>/smartaudit && cd smartaudit
   bash deploy/server/setup-oracle-arm.sh      # Docker, firewall, qemu, tool images, checks
   nano deploy/server/.env                     # fill in (see env.example)
   sudo docker compose -f deploy/server/compose.yml --env-file deploy/server/.env up -d --build
   ```
   The script prints the version of each tool as it runs inside its container. Those lines show the tools work on Arm.
6. Check: `curl https://api.yourdomain/api/health` returns `{"ok": true, "mode": "web"}`.

Notes:
- Native linux-arm64 solc exists only from 0.8.31. Older compilers run under qemu emulation
  (installed by the script). They are slower, and the service reports which versions are emulated.
  Set `ENABLE_AMD64_EMULATION=0` to skip, and the server then offers 0.8.31+ only.
- Updates: `git pull && sudo docker compose -f deploy/server/compose.yml --env-file deploy/server/.env up -d --build`.

## 3. Contribution service and database (20 minutes)

**FREE TIER**: Neon (0.5 GB storage, compute pauses when idle) or Supabase (500 MB; free projects
pause after a week without activity). Packages are tiny (under 8 KB), so either lasts a long time.

1. Create a free Postgres project and copy its connection string.
2. On the VM, set `DATABASE_URL` and `CONTRIB_ADMIN_TOKEN` (`openssl rand -hex 32`) in
   `deploy/server/.env`, then:
   `sudo docker compose -f deploy/server/compose.yml --env-file deploy/server/.env --profile contrib up -d --build`
3. Check: `curl https://contrib.yourdomain/v1/health`.

## 4. Web app on Cloudflare Pages (15 minutes)

**FREE TIER**: Cloudflare Pages (500 builds a month, unlimited static requests at the time of
writing). Turnstile (optional bot check) is free.

1. In Cloudflare, create a Pages project named `smartaudit` ("Direct upload").
2. Create an API token with the "Cloudflare Pages: Edit" permission.
3. In the GitHub repository settings:
   - Secrets: `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`.
   - Variables: `VITE_API_BASE=https://api.yourdomain`, `VITE_CONTRIB_BASE=https://contrib.yourdomain`,
     and optionally `VITE_TURNSTILE_SITEKEY`. Put the matching Turnstile secret in the server's
     `.env` as `TURNSTILE_SECRET`.
4. Push to `main`. The "Deploy web app" workflow builds the app and publishes it. The build writes
   a Content-Security-Policy that allows only those two hosts plus the model download.
5. Set `WEB_ORIGIN` in the server's `.env` to the Pages address (for example
   `https://smartaudit.pages.dev`) and restart compose, so the API accepts the site.

## 5. Continuous integration

`.github/workflows/ci.yml` runs on every push:
- Python unit tests, the scanner tests and the learning pipeline tests.
- Type checks, vitest, the web build and the Playwright end-to-end tests.
- The tool images, built with the sandbox isolation tests run against real containers.
- An arm64 and amd64 build of the server images.

Every Monday, and on demand, it also runs the full golden benchmark (about 15 minutes) and fails if
the results differ from `benchmarks/golden/results.json`. **FREE TIER**: GitHub Actions minutes are
unlimited for public repositories. Private repositories get 2,000 minutes a month, and macOS
minutes count ten times.

## 6. Desktop releases (30 minutes the first time)

The repository must be **public**: assets on a private repository's releases return 404 to anyone
who is not signed in with access, so the download page would not work.

1. Updater signing key. One was generated on 14 Dec 2026 at `~/.tauri/smartaudit.key` (password in
   `~/.tauri/smartaudit.key.password`, both readable only by the owner); its public key is in
   `tauri.conf.json` (`plugins.updater.pubkey`). Back both files up somewhere safe: losing them
   means installed apps can no longer update. To start over, run
   `npx tauri signer generate -w ~/.tauri/smartaudit.key` and replace the public key.
2. Add the repository secrets (Settings → Secrets and variables → Actions):
   `TAURI_SIGNING_PRIVATE_KEY` = contents of `~/.tauri/smartaudit.key`, and
   `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` = contents of `~/.tauri/smartaudit.key.password`.
   (`pbcopy < ~/.tauri/smartaudit.key` copies a file on macOS.) The release stops early if either is missing.
3. Prepare the version: bump `version` in `apps/desktop/src-tauri/tauri.conf.json`,
   `apps/desktop/src-tauri/Cargo.toml` and `apps/desktop/package.json` (all three must match), and
   add a `## <version> (<date>)` section to CHANGELOG.md. That section becomes the release notes and
   the update notes shown in the app. Check with `python3 .github/scripts/release.py check v<version>`.
4. Tag and push: `git tag -a v0.1.0 -m "SmartAudit 0.1.0" && git push origin v0.1.0`.
   The "Release desktop app" workflow then:
   - checks the tag against the versions and CHANGELOG, and that the signing secrets exist;
   - creates a **draft** release with the notes;
   - builds macOS (Apple Silicon and Intel, ad-hoc signed), Windows (NSIS .exe and .msi) and Linux
     (AppImage, .deb, .rpm) installers, each bundling the analysis sidecar and llama.cpp's
     `llama-server` (pinned to b13171; check the asset names when you change it);
   - adds fixed-name copies (`SmartAudit-macOS-AppleSilicon.dmg`, `SmartAudit-macOS-Intel.dmg`,
     `SmartAudit-Windows-x64-setup.exe`, `SmartAudit-Windows-x64.msi`,
     `SmartAudit-Linux-x86_64.AppImage`, `SmartAudit-Linux-amd64.deb`,
     `SmartAudit-Linux-x86_64.rpm`), `SHA256SUMS.txt` and one `latest.json` for the updater.
5. Install one build from the draft and check it: it starts, downloads the model, and can run an
   audit offline. Then press **Publish release**. Only then do the download page's links
   (`https://github.com/<owner>/smartaudit/releases/latest/download/<fixed name>`) and the in-app
   updater see it: `latest` ignores drafts and pre-releases.

A failed job can be re-run from the Actions page; the draft is reused and finalize rebuilds the
extra files. Once a release is published, the workflow refuses to touch it: tag a new version.

Not covered by free tiers: code signing. Without an Apple Developer ID ($99 a year) macOS shows an
"unidentified developer" warning (users right-click and choose Open). Without a Windows code-signing
certificate, SmartScreen warns. Linux AppImage and .deb packages need no signing. This is listed in
OPEN_QUESTIONS.md.

Desktop users need Docker Desktop (free for personal and education use; check its licence for
companies), or Slither, Mythril and Echidna on their PATH, to run the tools.

## 7. Models on Hugging Face (20 minutes)

**FREE TIER**: public Hugging Face model repositories are free. Large files are fine.

1. Create a model repository, for example `<you>/smartaudit-models`, and a write token.
2. Upload the GGUF base models chosen by the bake-off (ml/bakeoff/results/summary.json). Use the
   quantised files published by their authors where available and keep their licence files.
   Record each file's SHA-256 in `ml/publish/base_models.json`:
   ```json
   [{"id": "gemma4-e4b-q4", "file": "gemma-4-E4B-it-Q4_K_M.gguf", "url": "https://huggingface.co/<you>/smartaudit-models/resolve/main/gemma-4-E4B-it-Q4_K_M.gguf",
     "sha256": "<sha256sum of the file>", "size_bytes": 0, "min_ram_gb": 8, "ctx": 8192, "licence": "Apache-2.0"}]
   ```
3. Publish the first manifest, with base models only and no adapter or shared knowledge, so no
   gate is needed:
   `HF_TOKEN=... python ml/publish/publish.py --version 2026.12.0 --data ml/data/2026.12.0 --repo <you>/smartaudit-models --base-models ml/publish/base_models.json --base-only --push`
   (needs `pip install huggingface_hub`).
4. Set `MANIFEST_URL` in `lib.rs` to `https://huggingface.co/<you>/smartaudit-models/resolve/main/manifest.json`.

## 8. Learning loop (per release, about 2 hours of work)

**FREE TIER**: Kaggle notebooks with a GPU (about 30 GPU hours a week, phone verification needed;
quota and GPU type can change).

1. Close a contribution run (this freezes the packages; withdrawals are refused after it), then
   export it:
   ```bash
   RUN=$(curl -s -X POST -H "x-admin-token: $TOKEN" https://contrib.yourdomain/v1/admin/runs | python3 -c 'import json,sys;print(json.load(sys.stdin)["run_id"])')
   curl -s -H "x-admin-token: $TOKEN" https://contrib.yourdomain/v1/admin/runs/$RUN > run.json
   ```
2. Build the dataset: `python ml/dataset/build_dataset.py --run run.json --out ml/data/2026.12.1`.
3. Review `ml/data/2026.12.1/patterns_for_review.json`. Write
   `ml/release/approvals/2026.12.1.json` with your name, the date, the approved pattern keys and the
   `sft_sha256` from `dataset_card.json`. Then rebuild with `--approved` pointing at that file.
4. Upload `sft.jsonl` as a private Kaggle dataset named `smartaudit-sft` and run
   `ml/train/train_qlora.ipynb`. Download `adapter.gguf` and `training_card.json` into the data folder.
5. Evaluate: start `llama-server -m <base>.gguf --lora adapter.gguf --port 8080`, then
   `python ml/eval/evaluate.py --engine llamacpp:http://127.0.0.1:8080 --data ml/data/2026.12.1 --out ml/data/2026.12.1/eval.json`.
6. Gate: `python ml/release/gate.py --version 2026.12.1 --data ml/data/2026.12.1`. It must print
   GATE PASSED.
7. Publish with `ml/publish/publish.py ... --push`, then copy the score and recall into
   `ml/release/current.json` so the next release cannot regress. Apps pick up the new manifest
   the next time they check. The model never changes itself.

## If a free tier changes

| Service | What could change | Fallback |
|---------|-------------------|----------|
| Oracle Always Free | Smaller allowance, reclaimed instance, no Arm capacity | Any VM with Docker (the compose file is host-agnostic), for example a low-cost Arm VM from another provider. Or run the web app against a team member's machine through Cloudflare Tunnel (free) |
| Cloudflare Pages | Build limits | GitHub Pages (also static; set the CSP with a `<meta>` tag instead of `_headers`) |
| Neon / Supabase | Pausing, storage | The contrib service also runs on SQLite (`DATABASE_URL=sqlite:////var/lib/smartaudit/contrib.sqlite3`) on the VM |
| Hugging Face | Bandwidth or storage policy | GitHub Releases for GGUF files under 2 GB, with the manifest URLs changed |
| Kaggle | GPU quota | Google Colab free tier (same notebook; change the paths) |
| GitHub Actions | Minutes for private repositories | Keep the repository public, or build releases locally with `npm run tauri build` |
| DuckDNS | Service availability | Any domain; Cloudflare DNS is free |
