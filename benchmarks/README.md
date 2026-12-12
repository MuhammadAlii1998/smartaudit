# Benchmark contracts

| File | Origin | Purpose |
|------|--------|---------|
| `FrontRunningGasLab.sol` | **Original**, from the project folder | Front-running teaching lab (simulated mempool ordered by tip) |
| `slither_lab/Reentrancy.sol` | Substitute | Classic reentrancy |
| `slither_lab/IntegerOverflow.sol` | Substitute | Underflow inside an `unchecked` block (0.8) |
| `slither_lab/AccessControl.sol` | Substitute | Unprotected `setOwner`, `tx.origin` auth, unprotected `selfdestruct` |
| `slither_lab/FrontRunning.sol` | Substitute | First-come hash puzzle |
| `slither_lab/DenialOfService.sol` | Substitute | Push payments to the previous leader; unbounded refund loop |
| `slither_lab/FixedVault.sol` | Substitute | Secure control (CEI + lock) |
| `SlitherBenchmark_Reentrancy.sol` | Substitute | Six reentrancy cases: 5 vulnerable (classic, cross-function, cross-contract, read-only, claim flag) and 1 secure |
| `Echidna_BenchmarkTest.sol` | Substitute | Hand-written Echidna harness for the classic case |
| `EscrowContract.sol` | Substitute | Escrow whose `refund()` ignores the documented access rule (intent vs code) |

**Substitutes were written by Claude** because the originals were not attached. They follow the
descriptions in the research summary, but they are not the team's files, and the tools' behaviour
on them differs: for example Slither flags all five vulnerable substitute reentrancy cases, while
the team's report says Slither missed the cross-contract and read-only cases in the original
benchmark. To use the originals, replace the files with the same names and rerun the golden tests
(`make golden`); the expectations in `golden/expected.json` are then regenerated and reviewed.

`run_slither.sh` reproduces the old `slither_lab` run script: it runs Slither on every file.

## Golden run, 11 Dec 2026 (Docker images, Apple Silicon)

Full table: [golden/RESULTS.md](golden/RESULTS.md). Reports per file: `golden/reports/`.

- Merged report: 14 of 16 vulnerable cases found; both secure contracts get a false positive from Mythril only.
- Mythril's false positives are real tool output. On `FixedVault` it reports "State access after
  external call" at `locked = false;`, the reentrancy guard being reset after the call, plus a
  low-severity "external call to user-supplied address" and SWC-114 on the same call. In the merged
  report they carry one tool and no exploit evidence, so they rank low (score 0.40 against 0.90+
  for the confirmed reentrancy).
- Not found by any tool: `FrontRunning.sol` (commit-reveal puzzle; no Echidna template applies, see
  D19) and the gas-price front-running case in `FrontRunningGasLab.sol`. Front-running stays a
  known gap of the three tools, as the team's research found.
- Slither found all five substitute reentrancy cases. The team's originals differ (their Slither
  missed the cross-contract and read-only cases), so rerun with the original files when available.
