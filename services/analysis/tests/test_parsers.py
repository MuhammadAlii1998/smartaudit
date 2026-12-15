import json

from conftest import FIXTURES

from smartaudit_analysis.classify import mythril_class, slither_class
from smartaudit_analysis.runners import enclosing, parse_echidna, parse_mythril, parse_slither, resolve_offsets
from smartaudit_analysis.schema import VulnClass


def test_slither_real_output_parses():
    raw = (FIXTURES / "slither_reentrancy_benchmark.json").read_text()
    findings, err = parse_slither(raw, "/work")
    assert err is None
    reent = {(f.contract, f.function) for f in findings if f.check == "reentrancy-eth"}
    assert reent == {
        ("Case1_Classic", "withdraw"),
        ("Case2_CrossFunction", "withdraw"),
        ("Case3_CrossContract", "withdraw"),
        ("Case4_ReadOnly", "withdraw"),
        ("Case5_ClaimFlag", "claim"),
    }
    assert all(f.severity == 4 and f.vuln_class == VulnClass.REENTRANCY for f in findings if f.check == "reentrancy-eth")
    assert all(f.file == "SlitherBenchmark_Reentrancy.sol" for f in findings if f.file)
    assert not any(f.contract == "Case6_Secure" and f.vuln_class == VulnClass.REENTRANCY for f in findings)


def test_slither_failure_reported():
    findings, err = parse_slither('{"success": false, "error": "boom", "results": {}}', "/work")
    assert findings == [] and err == "boom"
    assert parse_slither("no json here", "/work")[1]


def test_class_maps():
    assert slither_class("reentrancy-no-eth") == VulnClass.REENTRANCY
    assert slither_class("tx-origin") == VulnClass.ACCESS_CONTROL
    assert slither_class("calls-loop") == VulnClass.DENIAL_OF_SERVICE
    assert slither_class("naming-convention") == VulnClass.OTHER
    assert mythril_class("SWC-101") == VulnClass.INTEGER_OVERFLOW
    assert mythril_class("114") == VulnClass.FRONT_RUNNING
    assert mythril_class(None) == VulnClass.OTHER


def test_mythril_real_v1_output():
    raw = (FIXTURES / "mythril_reentrancy_v1.json").read_text()
    findings, err = parse_mythril(raw, "/work")
    assert err is None
    got = sorted((f.check, f.line, f.contract, f.function) for f in findings)
    assert got == [
        ("SWC-107", 17, "ReentrancyVault", "withdraw"),
        ("SWC-107", 19, "ReentrancyVault", "withdraw"),
        ("SWC-114", 17, "ReentrancyVault", "withdraw"),
    ]
    assert all(f.file == "Reentrancy.sol" and f.exploit_backed for f in findings)
    assert {f.vuln_class for f in findings} == {VulnClass.REENTRANCY, VulnClass.FRONT_RUNNING}
    assert "Exploit transaction sequence" in findings[0].evidence


def test_mythril_error_reported():
    findings, err = parse_mythril('{"success": false, "error": "Solc experienced a fatal error", "issues": []}', "/work")
    assert findings == [] and "fatal" in err


SRC = """pragma solidity ^0.8.0;
contract V {
    mapping(address => uint) b;
    function withdraw() external {
        (bool ok, ) = msg.sender.call{value: b[msg.sender]}("");
        b[msg.sender] = 0;
    }
}
"""


def test_resolve_fills_missing_scope():
    from smartaudit_analysis.schema import Finding

    f = Finding(title="t", vuln_class=VulnClass.OTHER, file="V.sol", line=5, severity=2, tool="mythril", check="x")
    resolve_offsets([f], {"V.sol": SRC})
    assert (f.contract, f.function) == ("V", "withdraw")


def test_enclosing():
    assert enclosing(SRC, 6) == ("V", "withdraw")
    assert enclosing(SRC, 3) == ("V", None)


def test_echidna_real_log():
    raw = (FIXTURES / "echidna_reentrancy_log.txt").read_text()
    props = {"echidna_reentrancy_ReentrancyVault": (VulnClass.REENTRANCY, "ReentrancyVault", "withdraw")}
    findings, err = parse_echidna(raw, props, "__h.sol", "Reentrancy.sol")
    assert err is None and len(findings) == 1
    f = findings[0]
    assert f.exploit_backed and f.vuln_class == VulnClass.REENTRANCY and f.function == "withdraw"
    assert f.contract == "ReentrancyVault" and f.file == "Reentrancy.sol"
    assert "reentrancy_attack_0()" in f.evidence
    assert "Time delay" not in f.evidence


def test_echidna_all_passing():
    raw = "[status] tests: 0/1\n[Worker 0] Test limit reached. Stopping.\necho"
    findings, err = parse_echidna(raw, {}, None, None)
    assert findings == [] and err is None


def test_echidna_no_output():
    assert parse_echidna("", {}, None, None)[1]


def test_mythril_budget_is_split_across_contracts():
    from smartaudit_analysis.runners import mythril_execution_timeout

    assert mythril_execution_timeout(1) == 120  # capped by execution_timeout_s
    assert mythril_execution_timeout(7) == 34  # 300 * 0.8 / 7
    assert mythril_execution_timeout(100) == 15  # floor


def test_quick_depth_uses_smaller_limits_for_mythril_and_echidna():
    from smartaudit_analysis.runners import echidna_config_yaml, limits_for, mythril_argv
    from smartaudit_analysis.sandbox import LocalSandbox

    sb = LocalSandbox()
    full, quick = mythril_argv(sb, "a.sol"), mythril_argv(sb, "a.sol", depth="quick")
    val = lambda argv, flag: int(argv[argv.index(flag) + 1])  # noqa: E731
    assert val(quick, "--max-depth") < val(full, "--max-depth")
    assert val(quick, "--execution-timeout") < val(full, "--execution-timeout")
    assert limits_for("mythril", "quick").timeout_s < limits_for("mythril").timeout_s
    assert limits_for("echidna", "quick").timeout_s < limits_for("echidna").timeout_s
    assert limits_for("slither", "quick") == limits_for("slither")
    assert "testLimit: 5000" in echidna_config_yaml(depth="quick")
    assert "testLimit: 20000" in echidna_config_yaml()
