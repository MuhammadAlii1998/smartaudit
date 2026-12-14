# Open questions

Decisions that need the team, an account, or money. Everything else was decided and logged in
DECISIONS.md.

## Needs your accounts (cannot be done by the build)

1. **Deployment accounts**: Oracle Cloud, Cloudflare, a Postgres host (Neon or Supabase), Hugging
   Face, Kaggle. Each needs a person to sign up. Oracle also needs a credit card. Follow DEPLOY.md.
2. **Names and domains**: the API and contribution host names, the GitHub owner and the Hugging
   Face repository. Placeholders are listed in DEPLOY.md step 0.
3. **Updater signing key**: generated on 14 Dec 2026 (DEPLOY.md step 6); back it up. Losing the private key means
   installed apps can no longer update automatically.

## Needs money, or a decision not to spend it

4. **Code signing for desktop installers.** An Apple Developer ID costs $99 a year, and Windows
   certificates cost more. Without them, users see an "unidentified developer" or SmartScreen
   warning. Options: accept the warning for the student project (the current setup), or sign
   later.
5. **Fallback host if Oracle's free Arm VM is not available**: a low-cost VM, or running the server
   on a team member's machine through a free Cloudflare Tunnel.

## Needs the team's input

6. **Original benchmark files.** Only `FrontRunningGasLab.sol` was found on this machine. The
   other files are substitutes (benchmarks/README.md). Put the originals in `benchmarks/contracts/`,
   update `benchmarks/golden/cases.json`, and rerun the golden run. Results will change: for example,
   Slither found all five substitute reentrancy cases, while the team's research says it missed
   the cross-contract and read-only cases.
7. **The architecture plan and progress report** were not attached either. If they set different
   requirements (classes, severity scale, weights), the config files are the place to change them.
8. **Gemma 4 on the desktop.** The 9.5 GB Gemma 4 E4B download could not finish on this network,
   so the bake-off ran on the local Qwen3 8B and Llama 3.1 8B only. Rerun it on a better
   connection, then fill `ml/publish/base_models.json` with the chosen files:
   `python ml/bakeoff/bakeoff.py --models ollama:gemma4:e2b ollama:gemma4:e4b ollama:gemma4:12b ollama:qwen3.5:4b ollama:qwen3.5:9b`
9. **Minimum contributors per pattern.** The default is 5; the gate refuses anything below 3. With
   a small class-sized user base, 5 may mean no shared pattern for a long time.
10. **Who approves releases.** The gate needs a named team member in
    `ml/release/approvals/<version>.json`. Decide who, and whether two approvers are needed.
11. **Desktop tools without Docker.** On Windows, Mythril and Echidna have no simple native
    installer, so the desktop app needs Docker Desktop to run them. Docker Desktop is free for
    personal and education use but needs a paid licence in larger companies. Alternative: ship
    Slither only natively and mark the other two tabs "unavailable" (the interface already supports
    this state).
12. **Front-running.** No tool, nor the Echidna template, detects the commit-reveal puzzle or the
    gas-price race in the benchmark. Say so in the report and the presentation, or write a
    dedicated detector (out of scope for the MVP).
13. **Mythril false positives on reentrancy guards** (`locked = false;` after the call). They are
    kept, because they are real tool output, and they rank low. A merge rule could hide single-tool
    Mythril SWC-107 findings when the function has a lock modifier. Decide whether that is wanted.
14. **Licence of the project code.** Apache-2.0 is proposed (it is written in the desktop crate
    metadata) but there is no LICENSE file. The team, and possibly ESILV, should choose before the
    repository goes public.
