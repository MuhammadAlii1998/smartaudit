// SPDX-License-Identifier: MIT
// SUBSTITUTE: written by Claude because the original SlitherBenchmark_Reentrancy.sol was not attached.
// Six reentrancy cases: five vulnerable, one secure control.
pragma solidity ^0.8.20;

/// Case 1, vulnerable: classic single-function reentrancy (state written after the call).
contract Case1_Classic {
    mapping(address => uint256) public balances;

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}

/// Case 2, vulnerable: cross-function reentrancy. During the call in withdraw(),
/// the attacker calls transfer() and moves a balance that is about to be zeroed.
contract Case2_CrossFunction {
    mapping(address => uint256) public balances;
    bool private locked;

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function transfer(address to, uint256 amount) external {
        require(balances[msg.sender] >= amount);
        balances[to] += amount;
        balances[msg.sender] -= amount;
    }

    function withdraw() external {
        require(!locked);
        locked = true;
        uint256 amount = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
        locked = false;
    }
}

/// Case 3, vulnerable: cross-contract reentrancy. The ledger is a separate contract;
/// the bank's lock does not protect the ledger, which the attacker uses to re-spend.
contract Case3_Ledger {
    mapping(address => uint256) public credit;
    address public immutable bank;
    constructor() { bank = msg.sender; }
    function add(address who, uint256 v) external { require(msg.sender == bank); credit[who] += v; }
    function clear(address who) external { require(msg.sender == bank); credit[who] = 0; }
    function move(address to, uint256 v) external {
        require(credit[msg.sender] >= v);
        credit[msg.sender] -= v;
        credit[to] += v;
    }
}

contract Case3_CrossContract {
    Case3_Ledger public ledger;
    bool private locked;

    constructor() { ledger = new Case3_Ledger(); }

    function deposit() external payable { ledger.add(msg.sender, msg.value); }

    function withdraw() external {
        require(!locked);
        locked = true;
        uint256 amount = ledger.credit(msg.sender);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        ledger.clear(msg.sender);
        locked = false;
    }
}

/// Case 4, vulnerable: read-only reentrancy. During the callback, sharePrice()
/// reads totalShares that is already reduced while the ETH has already left,
/// so another protocol reading the price is misled.
contract Case4_ReadOnly {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    bool private locked;

    function deposit() external payable {
        shares[msg.sender] += msg.value;
        totalShares += msg.value;
    }

    function sharePrice() external view returns (uint256) {
        if (totalShares == 0) return 1e18;
        return (address(this).balance * 1e18) / totalShares;
    }

    function withdraw(uint256 amount) external {
        require(!locked);
        locked = true;
        require(shares[msg.sender] >= amount);
        shares[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        totalShares -= amount;
        locked = false;
    }
}

/// Case 5, vulnerable: reward claimed flag set after the external call.
contract Case5_ClaimFlag {
    mapping(address => bool) public claimed;
    uint256 public constant REWARD = 1 ether;

    receive() external payable {}

    function claim() external {
        require(!claimed[msg.sender]);
        (bool ok, ) = msg.sender.call{value: REWARD}("");
        require(ok);
        claimed[msg.sender] = true;
    }
}

/// Case 6, secure: checks-effects-interactions plus a lock.
contract Case6_Secure {
    mapping(address => uint256) public balances;
    bool private locked;

    modifier nonReentrant() { require(!locked); locked = true; _; locked = false; }

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
