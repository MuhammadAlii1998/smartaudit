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
