# Golden results, quick audit

Quick audit (`config/tools.json` → `quick`: Mythril max depth 12, 45 s per contract, 150 s in all;
Echidna 5,000 test sequences, 90 s) compared with the full run in `RESULTS.md`, same machine
(10 CPUs, 8 GB for Docker), one file at a time.

- **Time:** 901 s → 414 s for the ten files (−54%). Slowest file 216 s → 118 s. Slither took under
  1 s on every file, so its findings appear almost at once.
- **Merged report:** the same 14 of 16 vulnerable cases found, the same 2 false positives.
- **Per tool:** one difference. Mythril no longer finds `re-3-cross-contract` in
  `SlitherBenchmark_Reentrancy.sol`; Slither still does, so the merged report is unchanged.
- First try with a 90 s Mythril limit: Mythril timed out on that 8-contract file and lost all its
  findings there, hence 150 s.
- Small files are not faster: they already finished well inside the limits.

Rerun: `cd services/analysis && SMARTAUDIT_SANDBOX=docker ../../.venv/bin/python -m smartaudit_analysis.golden --depth quick`.

Generated 2026-12-15 by `python -m smartaudit_analysis.golden` with the Docker tool images.
Real tool output on the benchmark contracts (most are substitutes; see benchmarks/README.md).

| File | Case | Vulnerable | Slither | Mythril | Echidna | Merged report |
|------|------|-----------|---------|---------|---------|---------------|
| slither_lab/Reentrancy.sol | lab-reentrancy | yes | found | found | found | found |
| slither_lab/IntegerOverflow.sol | lab-overflow | yes | missed | found | found | found |
| slither_lab/AccessControl.sol | lab-access-setowner | yes | found | missed | found | found |
| slither_lab/AccessControl.sol | lab-access-txorigin | yes | found | found | found | found |
| slither_lab/AccessControl.sol | lab-access-kill | yes | found | found | found | found |
| slither_lab/FrontRunning.sol | lab-frontrun | yes | missed | missed | (skipped) | missed |
| slither_lab/DenialOfService.sol | lab-dos-bid | yes | missed | missed | found | found |
| slither_lab/DenialOfService.sol | lab-dos-refundall | yes | found | missed | missed | found |
| slither_lab/FixedVault.sol | lab-fixed-vault | no | clean | FALSE POSITIVE | clean | FALSE POSITIVE |
| SlitherBenchmark_Reentrancy.sol | re-1-classic | yes | found | found | found | found |
| SlitherBenchmark_Reentrancy.sol | re-2-cross-function | yes | found | found | missed | found |
| SlitherBenchmark_Reentrancy.sol | re-3-cross-contract | yes | found | missed | missed | found |
| SlitherBenchmark_Reentrancy.sol | re-4-read-only | yes | found | missed | missed | found |
| SlitherBenchmark_Reentrancy.sol | re-5-claim-flag | yes | found | found | missed | found |
| SlitherBenchmark_Reentrancy.sol | re-6-secure | no | clean | FALSE POSITIVE | clean | FALSE POSITIVE |
| EscrowContract.sol | escrow-refund | yes | found | missed | missed | found |
| FrontRunningGasLab.sol | gaslab-frontrun | yes | missed | missed | missed | missed |
| Echidna_BenchmarkTest.sol | echidna-harness-vault | yes | found | found | found | found |

| Tool | Found | Missed | False positives | Clean secure cases |
|---|---|---|---|---|
| slither | 12 | 4 | 0 | 2 |
| mythril | 8 | 8 | 2 | 0 |
| echidna | 8 | 8 | 0 | 2 |
| merged | 14 | 2 | 2 | 0 |

Run time per file (seconds): slither_lab/Reentrancy.sol 29.2, slither_lab/IntegerOverflow.sol 13.8, slither_lab/AccessControl.sol 14.9, slither_lab/FrontRunning.sol 15.1, slither_lab/DenialOfService.sol 48.2, slither_lab/FixedVault.sol 32.0, SlitherBenchmark_Reentrancy.sol 118.0, EscrowContract.sol 13.2, FrontRunningGasLab.sol 54.5, Echidna_BenchmarkTest.sol 75.3
