// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Secure Relayer with Gas Limits
 * @notice Protects against gas griefing attacks
 */
contract SecureRelayer {
    mapping(address => uint256) public nonces;
    uint256 public constant MAX_GAS_PER_CALL = 100000;
    
    event TransactionRelayed(address indexed from, address indexed to, bool success);
    
    /// @notice SECURE: Limits gas forwarded to prevent griefing
    function relayTransaction(
        address target,
        bytes calldata data,
        uint256 nonce
    ) external returns (bool) {
        require(nonces[msg.sender] == nonce, "Invalid nonce");
        nonces[msg.sender]++;
        
        // SECURE: Limit gas to prevent griefing
        (bool success, ) = target.call{gas: MAX_GAS_PER_CALL}(data);
        
        emit TransactionRelayed(msg.sender, target, success);
        return success;
    }
    
    /// @notice SECURE: Batch processing with gas limits per call
    function batchRelay(
        address[] calldata targets,
        bytes[] calldata data
    ) external {
        require(targets.length == data.length, "Length mismatch");
        require(targets.length <= 50, "Too many transactions");
        
        // SECURE: Each call has limited gas
        for (uint256 i = 0; i < targets.length; i++) {
            (bool success, ) = targets[i].call{gas: MAX_GAS_PER_CALL}(data[i]);
            // Intentionally ignoring success for batch operations
            success; // Silence unused variable warning
        }
    }
}

/**
 * @title Secure Airdrop Contract
 * @notice Protected against gas griefing via pull pattern
 */
contract SecureAirdrop {
    address public owner;
    mapping(address => uint256) public claimable;
    
    event AirdropAllocated(address indexed recipient, uint256 amount);
    event AirdropClaimed(address indexed recipient, uint256 amount);
    
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    
    constructor() {
        owner = msg.sender;
    }
    
    function deposit() external payable {}
    
    /// @notice SECURE: Allocate airdrops without sending (push pattern avoided)
    function allocateAirdrop(address[] calldata recipients, uint256 amount) external onlyOwner {
        require(recipients.length <= 200, "Too many recipients");
        
        for (uint256 i = 0; i < recipients.length; i++) {
            require(recipients[i] != address(0), "Invalid recipient");
            claimable[recipients[i]] += amount;
            emit AirdropAllocated(recipients[i], amount);
        }
    }
    
    /// @notice SECURE: Pull pattern - recipients claim their own funds
    function claim() external {
        uint256 amount = claimable[msg.sender];
        require(amount > 0, "Nothing to claim");
        
        claimable[msg.sender] = 0;
        
        // SECURE: Limited gas with transfer, or use call with gas limit
        (bool success, ) = msg.sender.call{value: amount, gas: 50000}("");
        
        if (!success) {
            // Revert allocation if transfer fails
            claimable[msg.sender] = amount;
            revert("Claim failed");
        }
        
        emit AirdropClaimed(msg.sender, amount);
    }
    
    /// @notice Alternative: Batch claim with gas limits
    function batchClaim(address[] calldata recipients) external onlyOwner {
        require(recipients.length <= 50, "Too many recipients");
        
        for (uint256 i = 0; i < recipients.length; i++) {
            uint256 amount = claimable[recipients[i]];
            if (amount > 0) {
                claimable[recipients[i]] = 0;
                
                // SECURE: Limited gas per call
                (bool success, ) = recipients[i].call{value: amount, gas: 50000}("");
                
                if (success) {
                    emit AirdropClaimed(recipients[i], amount);
                } else {
                    // Restore allocation if failed
                    claimable[recipients[i]] = amount;
                }
            }
        }
    }
}