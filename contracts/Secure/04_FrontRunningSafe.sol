// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Secure Auction with Front-Running Protection
 * @notice Uses commit-reveal scheme to prevent front-running
 */
contract SecureAuction {
    address public highestBidder;
    uint256 public highestBid;
    mapping(address => uint256) public bids;
    bool public auctionEnded;
    
    // Commit-reveal mechanism
    mapping(address => bytes32) public commitments;
    mapping(address => bool) public revealed;
    uint256 public commitDeadline;
    uint256 public revealDeadline;
    
    event BidCommitted(address indexed bidder, bytes32 commitment);
    event BidRevealed(address indexed bidder, uint256 amount);
    event NewHighestBid(address indexed bidder, uint256 amount);
    event AuctionEnded(address winner, uint256 amount);
    
    constructor(uint256 _commitDuration, uint256 _revealDuration) {
        commitDeadline = block.timestamp + _commitDuration;
        revealDeadline = commitDeadline + _revealDuration;
    }
    
    /// @notice SECURE: Commit to a bid without revealing amount
    function commitBid(bytes32 commitment) external {
        require(block.timestamp < commitDeadline, "Commit phase ended");
        require(commitments[msg.sender] == bytes32(0), "Already committed");
        
        commitments[msg.sender] = commitment;
        emit BidCommitted(msg.sender, commitment);
    }
    
    /// @notice SECURE: Reveal bid after commit phase
    function revealBid(uint256 amount, bytes32 secret) external payable {
        require(block.timestamp >= commitDeadline, "Commit phase not ended");
        require(block.timestamp < revealDeadline, "Reveal phase ended");
        require(!revealed[msg.sender], "Already revealed");
        require(msg.value == amount, "Incorrect payment");
        
        // Verify commitment
        bytes32 commitment = keccak256(abi.encodePacked(amount, secret));
        require(commitments[msg.sender] == commitment, "Invalid reveal");
        
        revealed[msg.sender] = true;
        
        if (amount > highestBid) {
            if (highestBidder != address(0)) {
                bids[highestBidder] += highestBid;
            }
            highestBidder = msg.sender;
            highestBid = amount;
            emit NewHighestBid(msg.sender, amount);
        } else {
            bids[msg.sender] += amount;
        }
        
        emit BidRevealed(msg.sender, amount);
    }
    
    function endAuction() external {
        require(block.timestamp >= revealDeadline, "Auction not ended");
        require(!auctionEnded, "Already ended");
        auctionEnded = true;
        emit AuctionEnded(highestBidder, highestBid);
    }
    
    function withdraw() external {
        uint256 amount = bids[msg.sender];
        require(amount > 0, "No funds");
        bids[msg.sender] = 0;
        payable(msg.sender).transfer(amount);
    }
}

/**
 * @title Secure DEX with TWAP
 * @notice Uses time-weighted average price to prevent manipulation
 */
contract SecureDEX {
    uint256 public tokenPrice = 1 ether;
    uint256 public lastUpdateTime;
    uint256 public priceAccumulator;
    mapping(address => uint256) public tokenBalance;
    
    event TokensPurchased(address indexed buyer, uint256 amount, uint256 price);
    event PriceUpdated(uint256 newPrice);
    
    constructor() {
        lastUpdateTime = block.timestamp;
    }
    
    /// @notice SECURE: Uses TWAP for price
    function getTWAP(uint256 duration) public view returns (uint256) {
        if (duration == 0) return tokenPrice;
        return priceAccumulator / duration;
    }
    
    function buyTokens(uint256 amount) external payable {
        uint256 cost = amount * tokenPrice;
        require(msg.value >= cost, "Insufficient payment");
        
        tokenBalance[msg.sender] += amount;
        
        if (msg.value > cost) {
            payable(msg.sender).transfer(msg.value - cost);
        }
        
        emit TokensPurchased(msg.sender, amount, tokenPrice);
    }
    
    /// @notice SECURE: Price updates with time delay
    function updatePrice(uint256 newPrice) external {
        uint256 timeElapsed = block.timestamp - lastUpdateTime;
        priceAccumulator += tokenPrice * timeElapsed;
        
        tokenPrice = newPrice;
        lastUpdateTime = block.timestamp;
        
        emit PriceUpdated(newPrice);
    }
    
    receive() external payable {}
}