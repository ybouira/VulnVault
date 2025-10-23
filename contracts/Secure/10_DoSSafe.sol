// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Secure Auction with Pull Pattern
 * @notice Protected against DoS via failed transfers
 */
contract SecureAuctionDoS {
    address public leader;
    uint256 public highestBid;
    mapping(address => uint256) public pendingReturns;
    
    event NewBid(address indexed bidder, uint256 amount);
    event RefundAvailable(address indexed bidder, uint256 amount);
    
    /// @notice SECURE: Uses pull pattern instead of push
    function bid() external payable {
        require(msg.value > highestBid, "Bid too low");
        
        // SECURE: Don't send refund immediately, let them withdraw
        if (leader != address(0)) {
            pendingReturns[leader] += highestBid;
            emit RefundAvailable(leader, highestBid);
        }
        
        leader = msg.sender;
        highestBid = msg.value;
        
        emit NewBid(msg.sender, msg.value);
    }
    
    /// @notice SECURE: Pull pattern for withdrawals
    function withdraw() external {
        uint256 amount = pendingReturns[msg.sender];
        require(amount > 0, "No funds to withdraw");
        
        pendingReturns[msg.sender] = 0;
        
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
    }
}

/**
 * @title Secure Distributor
 * @notice Protected against unbounded loop DoS
 */
contract SecureDistributor {
    address public owner;
    address[] public recipients;
    mapping(address => uint256) public claimable;
    uint256 public constant MAX_RECIPIENTS = 100;
    
    event RecipientAdded(address indexed recipient);
    event FundsAllocated(uint256 totalAmount);
    event FundsClaimed(address indexed recipient, uint256 amount);
    
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    
    constructor() {
        owner = msg.sender;
    }
    
    /// @notice SECURE: Limit array size
    function addRecipient(address recipient) external onlyOwner {
        require(recipients.length < MAX_RECIPIENTS, "Too many recipients");
        require(recipient != address(0), "Invalid address");
        recipients.push(recipient);
        emit RecipientAdded(recipient);
    }
    
    /// @notice SECURE: Allocate instead of distribute (pull pattern)
    function allocate() external payable onlyOwner {
        require(recipients.length > 0, "No recipients");
        uint256 amountPerRecipient = msg.value / recipients.length;
        
        // SECURE: Just update balances, don't transfer
        for (uint256 i = 0; i < recipients.length; i++) {
            claimable[recipients[i]] += amountPerRecipient;
        }
        
        emit FundsAllocated(msg.value);
    }
    
    /// @notice SECURE: Recipients claim their own funds
    function claim() external {
        uint256 amount = claimable[msg.sender];
        require(amount > 0, "Nothing to claim");
        
        claimable[msg.sender] = 0;
        payable(msg.sender).transfer(amount);
        
        emit FundsClaimed(msg.sender, amount);
    }
    
    /// @notice SECURE: Paginated distribution if needed
    function distributePaginated(uint256 startIndex, uint256 count) external onlyOwner {
        require(startIndex < recipients.length, "Invalid start");
        uint256 endIndex = startIndex + count;
        if (endIndex > recipients.length) {
            endIndex = recipients.length;
        }
        
        for (uint256 i = startIndex; i < endIndex; i++) {
            uint256 amount = claimable[recipients[i]];
            if (amount > 0) {
                claimable[recipients[i]] = 0;
                payable(recipients[i]).transfer(amount);
                emit FundsClaimed(recipients[i], amount);
            }
        }
    }
}