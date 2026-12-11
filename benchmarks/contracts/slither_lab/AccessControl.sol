// SPDX-License-Identifier: MIT
// SUBSTITUTE: written by Claude because the original slither_lab files were not attached.
pragma solidity ^0.8.20;

/// Vulnerability class: access control.
/// setOwner() has no access check, and sweep() authorises with tx.origin.
contract AccessWallet {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    receive() external payable {}

    function setOwner(address newOwner) external {
        owner = newOwner;
    }

    function sweep(address payable to) external {
        require(tx.origin == owner, "not owner");
        to.transfer(address(this).balance);
    }

    function kill() external {
        selfdestruct(payable(msg.sender));
    }
}
