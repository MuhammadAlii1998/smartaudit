// SPDX-License-Identifier: MIT
// SUBSTITUTE: written by Claude because the original slither_lab files were not attached.
pragma solidity ^0.8.20;

/// Vulnerability class: reentrancy.
/// The balance is cleared after the external call, so a contract receiver can re-enter withdraw().
contract ReentrancyVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
        balances[msg.sender] = 0;
    }

    function totalHeld() external view returns (uint256) {
        return address(this).balance;
    }
}
