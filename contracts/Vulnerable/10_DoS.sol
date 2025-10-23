// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Vulnerable DoS Contract
 * @notice VULNERABLE to Denial of Service attacks
 * @dev DO NOT USE IN PRODUCTION
 */
contract VulnerableAuctionDoS {
    address public leader;
    uint256 public highestBid;
    
    /// @notice VULNERABLE: DoS via revert
    function bid() external payable {
        require(msg.value > highestBid, "Bid too low");
        
        // VULNERABILITY: If leader is malicious contract that reverts,
        // no one else can bid
        (bool success, ) = leader.call{value: highestBid}("");
        require(success, "Refund failed");
        
        leader = msg.sender;
        highestBid = msg.value;
    }
}

contract VulnerableDistributor {
    address[] public recipients;
    
    function addRecipient(address recipient) external {
        recipients.push(recipient);
    }
    
    /// @notice VULNERABLE: Unbounded loop DoS
    function distribute() external payable {
        // VULNERABILITY: Array can grow unbounded, causing out-of-gas
        for (uint256 i = 0; i < recipients.length; i++) {
            payable(recipients[i]).transfer(msg.value / recipients.length);
        }
    }
}