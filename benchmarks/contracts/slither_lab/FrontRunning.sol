// SPDX-License-Identifier: MIT
// SUBSTITUTE: written by Claude because the original slither_lab files were not attached.
pragma solidity ^0.8.20;

/// Vulnerability class: front-running.
/// Whoever submits the preimage first wins, so a watcher can copy the answer
/// from the mempool and outbid the solver's tip.
contract HashPuzzle {
    bytes32 public immutable target;
    address public winner;

    constructor(bytes32 _target) payable {
        target = _target;
    }

    function solve(string calldata answer) external {
        require(winner == address(0), "already solved");
        require(keccak256(abi.encodePacked(answer)) == target, "wrong answer");
        winner = msg.sender;
        (bool ok, ) = payable(msg.sender).call{value: address(this).balance}("");
        require(ok, "payout failed");
    }
}
