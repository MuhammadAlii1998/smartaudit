// SPDX-License-Identifier: MIT
// SUBSTITUTE: written by Claude because the original EscrowContract.sol was not attached.
pragma solidity ^0.8.20;

/// A three-party escrow. Intended rules (from the comments, which the assistant
/// should compare with the code):
///   - only the buyer or the arbiter may release the funds to the seller;
///   - only the seller or the arbiter may refund the buyer;
///   - funds can move only once.
/// Planted defect: refund() checks nothing, so anyone can send the funds back
/// to the buyer (an access-control discrepancy between intent and code).
contract EscrowContract {
    address public immutable buyer;
    address payable public immutable seller;
    address public immutable arbiter;
    bool public settled;

    constructor(address payable _seller, address _arbiter) payable {
        require(msg.value > 0, "fund the escrow");
        buyer = msg.sender;
        seller = _seller;
        arbiter = _arbiter;
    }

    function release() external {
        require(msg.sender == buyer || msg.sender == arbiter, "not allowed");
        require(!settled, "settled");
        settled = true;
        (bool ok, ) = seller.call{value: address(this).balance}("");
        require(ok, "release failed");
    }

    function refund() external {
        require(!settled, "settled");
        settled = true;
        (bool ok, ) = payable(buyer).call{value: address(this).balance}("");
        require(ok, "refund failed");
    }
}
