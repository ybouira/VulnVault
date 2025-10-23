// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Vulnerable Front-Running Contract
 * @notice This contract is INTENTIONALLY VULNERABLE to front-running attacks
 * @dev DO NOT USE IN PRODUCTION
 * 
 * Vulnerability: Transaction ordering dependency allows attackers to observe
 * pending transactions and submit their own with higher gas to execute first.
 */
contract VulnerableAuction {
    address public highestBidder;
    uint256 public highestBid;
    mapping(address => uint256) public bids;
    bool public auctionEnded;
    
    event NewHighestBid(address indexed bidder, uint256 amount);
    event AuctionEnded(address winner, uint256 amount);
    
    /// @notice Place a bid - VULNERABLE TO FRONT-RUNNING
    function bid() external payable {
        require(!auctionEnded, "Auction ended");
        require(msg.value > highestBid, "Bid too low");
        
        // VULNERABILITY: Attacker can see this transaction in mempool
        // and front-run with a slightly higher bid
        
        // Refund previous highest bidder
        if (highestBidder != address(0)) {
            bids[highestBidder] += highestBid;
        }
        
        highestBidder = msg.sender;
        highestBid = msg.value;
        
        emit NewHighestBid(msg.sender, msg.value);
    }
    
    /// @notice End auction
    function endAuction() external {
        require(!auctionEnded, "Already ended");
        auctionEnded = true;
        emit AuctionEnded(highestBidder, highestBid);
    }
    
    /// @notice Withdraw refunded bids
    function withdraw() external {
        uint256 amount = bids[msg.sender];
        require(amount > 0, "No funds to withdraw");
        
        bids[msg.sender] = 0;
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
    }
}

/**
 * @title Vulnerable DEX (Decentralized Exchange)
 * @notice VULNERABLE to front-running on price updates
 */
contract VulnerableDEX {
    uint256 public tokenPrice = 1 ether; // Price in wei per token
    mapping(address => uint256) public tokenBalance;
    
    event TokensPurchased(address indexed buyer, uint256 amount, uint256 price);
    event PriceUpdated(uint256 newPrice);
    
    /// @notice Buy tokens at current price - VULNERABLE TO FRONT-RUNNING
    function buyTokens(uint256 amount) external payable {
        uint256 cost = amount * tokenPrice;
        require(msg.value >= cost, "Insufficient payment");
        
        // VULNERABILITY: If price update is pending, attacker can front-run
        // to buy at old price before update executes
        
        tokenBalance[msg.sender] += amount;
        
        // Refund excess
        if (msg.value > cost) {
            (bool success, ) = msg.sender.call{value: msg.value - cost}("");
            require(success, "Refund failed");
        }
        
        emit TokensPurchased(msg.sender, amount, tokenPrice);
    }
    
    /// @notice Update token price - VULNERABLE TO FRONT-RUNNING
    function updatePrice(uint256 newPrice) external {
        // VULNERABILITY: Anyone watching mempool can front-run this
        // by buying tokens before price increases or selling before decrease
        tokenPrice = newPrice;
        emit PriceUpdated(newPrice);
    }
    
    /// @notice Sell tokens back
    function sellTokens(uint256 amount) external {
        require(tokenBalance[msg.sender] >= amount, "Insufficient tokens");
        
        tokenBalance[msg.sender] -= amount;
        uint256 payout = amount * tokenPrice;
        
        (bool success, ) = msg.sender.call{value: payout}("");
        require(success, "Transfer failed");
    }
    
    receive() external payable {}
}

/**
 * @title Front-Running Attacker
 * @notice Demonstrates front-running exploitation
 */
contract FrontRunningAttacker {
    VulnerableAuction public auction;
    VulnerableDEX public dex;
    
    constructor(address _auction, address payable _dex) {
        auction = VulnerableAuction(_auction);
        dex = VulnerableDEX(_dex);
    }
    
    /// @notice Front-run an auction bid by bidding slightly more
    function frontRunBid(uint256 victimBid) external payable {
        // Attacker sees victim's bid in mempool and submits higher gas price
        // with bid just slightly higher than victim
        auction.bid{value: victimBid + 0.01 ether}();
    }
    
    /// @notice Front-run a price update by buying before price increase
    function frontRunPriceIncrease(uint256 amount) external payable {
        // Attacker sees price update transaction and buys at old price first
        dex.buyTokens{value: msg.value}(amount);
    }
    
    receive() external payable {}
}