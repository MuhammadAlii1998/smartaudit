// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * FrontRunningGasLab - a teaching lab for gas and front-running (Remix friendly).
 *
 * Remix has no real mempool, so this contract plays three roles:
 *   1. the MEMPOOL    : submitBuy() stores a pending purchase together with its tip
 *   2. the VALIDATOR  : mineBlock() sorts pending purchases by tip, highest first
 *   3. the ESCROW     : the first purchase that runs becomes the buyer, later ones revert
 *
 * No real ETH is moved. Fees are only CALCULATED as: gasUsed x (baseFee + tip).
 * Failed purchases still pay their fee, exactly like a reverted transaction on Ethereum.
 *
 * Two modes:
 *   - Vulnerable mode (default): anyone can become the buyer, so the highest tip wins.
 *   - Fixed mode: call setDesignatedBuyer(alice). Only Alice can succeed, so tips stop mattering.
 *
 * QUICK START (Remix VM, Account 1 = seller, Account 2 = Alice, Account 3 = Mallory)
 *   Deploy (Account 1) with:  157928000, 60000, 25000
 *   Account 2: submitBuy(10000000)       // Alice tip 0.01 gwei
 *   Account 3: submitBuy(1000000000)     // Mallory tip 1 gwei
 *   previewOrder()                       // shows Mallory first, although Alice arrived first
 *   mineBlock()                          // executes in tip order
 *   buyer(), lastBlock(0), lastBlock(1)  // read the result and the fees
 */
contract FrontRunningGasLab {
    struct PendingBuy {
        address sender;
        uint256 tipWei;   // priority fee per unit of gas, in wei
        uint256 arrival;  // 0 = arrived first
    }

    struct BlockResult {
        uint256 position;  // 1 = executed first in the block
        address sender;
        uint256 tipWei;
        bool success;
        uint256 gasUsed;
        uint256 feeWei;    // gasUsed x (baseFee + tip), charged even if the purchase fails
        string note;
    }

    address public seller;
    address public buyer;            // set when a purchase succeeds
    address public designatedBuyer;  // address(0) = vulnerable mode
    bool public purchased;

    uint256 public baseFeeWei;       // base fee per unit of gas, in wei
    uint256 public gasIfSuccess;     // gas units used by a successful buy()
    uint256 public gasIfRevert;      // gas units used by a buy() that reverts

    PendingBuy[] public pending;     // the simulated mempool
    BlockResult[] public lastBlock;  // result of the last mineBlock()

    event BuySubmitted(address indexed sender, uint256 tipWei, uint256 arrival);
    event BuyExecuted(
        uint256 position,
        address indexed sender,
        bool success,
        uint256 gasUsed,
        uint256 feeWei,
        string note
    );

    modifier onlySeller() {
        require(msg.sender == seller, "Only seller");
        _;
    }

    /**
     * _baseFeeWei    : e.g. 157928000 = 0.157928 gwei (a live reading from 4 Nov 2026)
     * _gasIfSuccess  : e.g. 60000 (an estimate; replace with the gas Remix shows for a real buy())
     * _gasIfRevert   : e.g. 25000 (an estimate; replace with the gas Remix shows for a reverted buy())
     */
    constructor(uint256 _baseFeeWei, uint256 _gasIfSuccess, uint256 _gasIfRevert) {
        require(_gasIfSuccess > 0 && _gasIfRevert > 0, "Gas must be positive");
        seller = msg.sender;
        baseFeeWei = _baseFeeWei;
        gasIfSuccess = _gasIfSuccess;
        gasIfRevert = _gasIfRevert;
    }

    // ---------------------------------------------------------------- mempool

    /// Add a pending purchase with a tip (in wei per unit of gas). 1 gwei = 1000000000 wei.
    function submitBuy(uint256 tipWei) external {
        require(pending.length < 10, "Mempool full");
        require(msg.sender != seller, "Seller cannot buy");
        for (uint256 i = 0; i < pending.length; i++) {
            require(pending[i].sender != msg.sender, "Already pending");
        }
        uint256 arrival = pending.length;
        pending.push(PendingBuy(msg.sender, tipWei, arrival));
        emit BuySubmitted(msg.sender, tipWei, arrival);
    }

    function pendingCount() external view returns (uint256) {
        return pending.length;
    }

    /// The order a validator would choose: highest tip first, ties by arrival.
    function previewOrder()
        external
        view
        returns (address[] memory senders, uint256[] memory tipsWei)
    {
        uint256[] memory idx = _orderByTip();
        senders = new address[](idx.length);
        tipsWei = new uint256[](idx.length);
        for (uint256 i = 0; i < idx.length; i++) {
            senders[i] = pending[idx[i]].sender;
            tipsWei[i] = pending[idx[i]].tipWei;
        }
    }

    // -------------------------------------------------------------- validator

    /// Execute every pending purchase in tip order and record what happened.
    function mineBlock() external {
        require(pending.length > 0, "Mempool is empty");
        uint256[] memory idx = _orderByTip();
        delete lastBlock;

        for (uint256 p = 0; p < idx.length; p++) {
            PendingBuy memory t = pending[idx[p]];
            bool ok = false;
            string memory note;

            if (purchased) {
                note = "Reverted: Already purchased";
            } else if (designatedBuyer != address(0) && t.sender != designatedBuyer) {
                note = "Reverted: Not the designated buyer";
            } else {
                ok = true;
                purchased = true;
                buyer = t.sender;
                note = "Success: became the buyer";
            }

            uint256 gasUsed = ok ? gasIfSuccess : gasIfRevert;
            uint256 fee = gasUsed * (baseFeeWei + t.tipWei);

            lastBlock.push(BlockResult(p + 1, t.sender, t.tipWei, ok, gasUsed, fee, note));
            emit BuyExecuted(p + 1, t.sender, ok, gasUsed, fee, note);
        }

        delete pending;
    }

    function lastBlockCount() external view returns (uint256) {
        return lastBlock.length;
    }

    // ------------------------------------------------------------- the fix

    /// Fixed mode: only this address can buy. Use address(0) to go back to vulnerable mode.
    function setDesignatedBuyer(address who) external onlySeller {
        designatedBuyer = who;
    }

    /// Clear the market so you can run another round.
    function resetMarket() external onlySeller {
        purchased = false;
        buyer = address(0);
        delete pending;
        delete lastBlock;
    }

    // ------------------------------------------------------------- helpers

    /// Fee in wei for a given gas amount and tip: gasUnits x (baseFee + tip).
    function estimateFeeWei(uint256 gasUnits, uint256 tipWei) external view returns (uint256) {
        return gasUnits * (baseFeeWei + tipWei);
    }

    /// Convert wei to gwei (rounded down) to make results easier to read.
    function toGwei(uint256 weiAmount) external pure returns (uint256) {
        return weiAmount / 1e9;
    }

    function _orderByTip() internal view returns (uint256[] memory idx) {
        uint256 n = pending.length;
        idx = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            idx[i] = i;
        }
        // selection sort: highest tip first, earlier arrival wins ties
        for (uint256 i = 0; i < n; i++) {
            uint256 best = i;
            for (uint256 j = i + 1; j < n; j++) {
                PendingBuy storage a = pending[idx[j]];
                PendingBuy storage b = pending[idx[best]];
                if (a.tipWei > b.tipWei || (a.tipWei == b.tipWei && a.arrival < b.arrival)) {
                    best = j;
                }
            }
            (idx[i], idx[best]) = (idx[best], idx[i]);
        }
    }
}
