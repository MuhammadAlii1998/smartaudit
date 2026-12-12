# Golden results

Generated 2026-12-11 by `python -m smartaudit_analysis.golden` with the Docker tool images.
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
| SlitherBenchmark_Reentrancy.sol | re-3-cross-contract | yes | found | found | missed | found |
| SlitherBenchmark_Reentrancy.sol | re-4-read-only | yes | found | missed | missed | found |
| SlitherBenchmark_Reentrancy.sol | re-5-claim-flag | yes | found | found | missed | found |
| SlitherBenchmark_Reentrancy.sol | re-6-secure | no | clean | FALSE POSITIVE | clean | FALSE POSITIVE |
| EscrowContract.sol | escrow-refund | yes | found | missed | missed | found |
| FrontRunningGasLab.sol | gaslab-frontrun | yes | missed | missed | missed | missed |
| Echidna_BenchmarkTest.sol | echidna-harness-vault | yes | found | found | found | found |

| Tool | Found | Missed | False positives | Clean secure cases |
|---|---|---|---|---|
| slither | 12 | 4 | 0 | 2 |
| mythril | 9 | 7 | 2 | 0 |
| echidna | 8 | 8 | 0 | 2 |
| merged | 14 | 2 | 2 | 0 |

Run time per file (seconds): slither_lab/Reentrancy.sol 26.9, slither_lab/IntegerOverflow.sol 124.7, slither_lab/AccessControl.sol 14.1, slither_lab/FrontRunning.sol 46.2, slither_lab/DenialOfService.sol 56.2, slither_lab/FixedVault.sol 31.8, SlitherBenchmark_Reentrancy.sol 215.8, EscrowContract.sol 52.1, FrontRunningGasLab.sol 214.6, Echidna_BenchmarkTest.sol 118.7
