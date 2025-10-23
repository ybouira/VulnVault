// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Vulnerable Gas Griefing Contract
 * @notice This contract is INTENTIONALLY VULNERABLE to gas griefing attacks
 * @dev DO NOT USE IN PRODUCTION
 * 
 * Vulnerability: Contracts that forward all available gas or rely on external
 * calls can be griefed by malicious contracts that consume excessive gas.
 */
contract VulnerableRelayer {
    mapping(address => uint256) public nonces;
    
    event TransactionRelayed(address indexed from, address indexed to, bool success);
    
    /// @notice VULNERABLE: Relays transaction with all available gas
    function relayTransaction(
        address target,
        bytes calldata data,
        uint256 nonce
    ) external returns (bool) {
        require(nonces[msg.sender] == nonce, "Invalid nonce");
        nonces[msg.sender]++;
        
        // VULNERABILITY: Forwarding all gas allows target to grief the relayer
        // Target can consume all gas, causing this transaction to fail
        // but still charge the relayer for gas
        (bool success, ) = target.call{gas: gasleft()}(data);
        
        emit TransactionRelayed(msg.sender, target, success);
        return success;
    }
    
    /// @notice VULNERABLE: Batch processing without gas limits
    function batchRelay(
        address[] calldata targets,
        bytes[] calldata data
    ) external {
        require(targets.length == data.length, "Length mismatch");
        
        // VULNERABILITY: One malicious target can consume all gas
        // preventing other transactions from executing
        for (uint256 i = 0; i < targets.length; i++) {
            (bool success, ) = targets[i].call(data[i]);
            // Intentionally ignoring success - this is vulnerable code
            success; // Silence unused variable warning
        }
    }
}

/**
 * @title Vulnerable Airdrop Contract
 * @notice VULNERABLE to gas griefing via malicious receive functions
 */
contract VulnerableAirdrop {
    address public owner;
    
    event AirdropSent(address indexed recipient, uint256 amount);
    event AirdropFailed(address indexed recipient, uint256 amount);
    
    constructor() {
        owner = msg.sender;
    }
    
    /// @notice Deposit funds for airdrop
    function deposit() external payable {}
    
    /// @notice VULNERABLE: Airdrop to multiple recipients
    function airdrop(address[] calldata recipients, uint256 amount) external {
        require(msg.sender == owner, "Not owner");
        
        for (uint256 i = 0; i < recipients.length; i++) {
            // VULNERABILITY: Malicious recipient can implement expensive receive()
            // consuming all gas and preventing other recipients from receiving funds
            (bool success, ) = recipients[i].call{value: amount}("");
            
            if (success) {
                emit AirdropSent(recipients[i], amount);
            } else {
                emit AirdropFailed(recipients[i], amount);
            }
        }
    }
    
    /// @notice VULNERABLE: Single airdrop with unlimited gas
    function singleAirdrop(address recipient, uint256 amount) external {
        require(msg.sender == owner, "Not owner");
        
        // VULNERABILITY: No gas limit on external call
        (bool success, ) = recipient.call{value: amount}("");
        require(success, "Airdrop failed");
        
        emit AirdropSent(recipient, amount);
    }
}

/**
 * @title Gas Griefing Attacker
 * @notice Malicious contract that consumes excessive gas
 */
contract GasGriefingAttacker {
    uint256 public wasteGas;
    
    /// @notice Malicious receive that wastes gas
    receive() external payable {
        // Waste gas with expensive operations
        for (uint256 i = 0; i < 1000; i++) {
            wasteGas = wasteGas + i;
        }
    }
    
    /// @notice Malicious fallback
    fallback() external payable {
        // Infinite loop to consume all gas
        while (true) {
            wasteGas++;
        }
    }
}