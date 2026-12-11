// SPDX-License-Identifier: MIT
// SUBSTITUTE: written by Claude because the original slither_lab files were not attached.
pragma solidity ^0.8.20;

/// The fixed version of ReentrancyVault: checks, effects, interactions,
/// plus a simple reentrancy lock. This is the "secure" control contract.
contract FixedVault {
    mapping(address => uint256) public balances;
    bool private locked;

    modifier nonReentrant() {
        require(!locked, "reentrant call");
        locked = true;
        _;
        locked = false;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }
}
