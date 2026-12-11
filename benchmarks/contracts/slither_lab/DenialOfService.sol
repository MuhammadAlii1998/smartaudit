// SPDX-License-Identifier: MIT
// SUBSTITUTE: written by Claude because the original slither_lab files were not attached.
pragma solidity ^0.8.20;

/// Vulnerability class: denial of service.
/// refundAll() pushes payments in an unbounded loop: one reverting receiver,
/// or enough bidders, blocks every refund. bid() also refunds the previous
/// leader with transfer(), so a contract leader that rejects ETH freezes the auction.
contract DosAuction {
    address public leader;
    uint256 public highestBid;
    address[] public bidders;
    mapping(address => uint256) public deposits;

    function bid() external payable {
        require(msg.value > highestBid, "bid too low");
        if (leader != address(0)) {
            payable(leader).transfer(highestBid);
        }
        leader = msg.sender;
        highestBid = msg.value;
        bidders.push(msg.sender);
        deposits[msg.sender] += msg.value;
    }

    function refundAll() external {
        for (uint256 i = 0; i < bidders.length; i++) {
            address b = bidders[i];
            uint256 amount = deposits[b];
            deposits[b] = 0;
            payable(b).transfer(amount);
        }
    }
}
