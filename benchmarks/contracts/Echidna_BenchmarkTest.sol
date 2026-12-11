// SPDX-License-Identifier: MIT
// SUBSTITUTE: written by Claude because the original Echidna_BenchmarkTest.sol was not attached.
// Echidna harness for the classic reentrancy case. The harness plays the attacker:
// it deposits, then withdraws with a receive() hook that re-enters once.
// Invariant: the vault never pays out more than was deposited.
pragma solidity ^0.8.20;

contract TargetVault {
    mapping(address => uint256) public balances;

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}

contract Echidna_BenchmarkTest {
    TargetVault internal vault;
    uint256 internal deposited;
    uint256 internal received;
    bool internal reenter;

    constructor() payable {
        vault = new TargetVault();
    }

    receive() external payable {
        received += msg.value;
        if (reenter && address(vault).balance >= msg.value && msg.value > 0) {
            reenter = false;
            vault.withdraw();
        }
    }

    function doDeposit(uint256 amount) external {
        amount = 1 + (amount % 1 ether);
        if (address(this).balance < amount) return;
        deposited += amount;
        vault.deposit{value: amount}();
    }

    function doSeedOther() external {
        // a second depositor's money sits in the vault, so there is something to steal
        if (address(this).balance < 1 ether) return;
        Donor d = new Donor{value: 1 ether}();
        d.give(vault);
    }

    function doWithdraw(bool attack) external {
        reenter = attack;
        vault.withdraw();
        reenter = false;
    }

    function echidna_no_overpayment() external view returns (bool) {
        return received <= deposited;
    }
}

contract Donor {
    constructor() payable {}
    function give(TargetVault v) external { v.deposit{value: address(this).balance}(); }
}
