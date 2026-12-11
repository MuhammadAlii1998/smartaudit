// SPDX-License-Identifier: MIT
// SUBSTITUTE: written by Claude because the original slither_lab files were not attached.
pragma solidity ^0.8.20;

/// Vulnerability class: integer overflow and underflow.
/// Solidity 0.8 checks arithmetic, but an unchecked block turns the checks off.
/// transfer() underflows the sender balance when amount > balance.
contract UncheckedToken {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    constructor(uint256 supply) {
        balanceOf[msg.sender] = supply;
        totalSupply = supply;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        unchecked {
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount;
        }
        return true;
    }

    function batchBonus(address[] calldata users, uint256 bonus) external {
        unchecked {
            uint256 total = users.length * bonus;
            require(balanceOf[msg.sender] >= total, "insufficient");
            balanceOf[msg.sender] -= total;
            for (uint256 i = 0; i < users.length; i++) {
                balanceOf[users[i]] += bonus;
            }
        }
    }
}
