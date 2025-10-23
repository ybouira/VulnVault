// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Vulnerable Delegatecall Contract
 * @notice This contract is INTENTIONALLY VULNERABLE to delegatecall misuse
 * @dev DO NOT USE IN PRODUCTION
 * 
 * Vulnerability: delegatecall executes code in the context of the calling contract,
 * allowing malicious contracts to modify storage variables.
 */
contract VulnerableProxy {
    address public owner;
    address public implementation;
    uint256 public value;
    
    event ImplementationUpdated(address indexed newImplementation);
    event DelegateCallExecuted(address indexed target, bytes data);
    
    constructor() {
        owner = msg.sender;
    }
    
    /// @notice Set implementation contract
    function setImplementation(address _implementation) external {
        require(msg.sender == owner, "Not owner");
        implementation = _implementation;
        emit ImplementationUpdated(_implementation);
    }
    
    /// @notice VULNERABLE: Unrestricted delegatecall to any address
    function execute(address target, bytes calldata data) external payable {
        // VULNERABILITY: No validation of target address
        // Attacker can pass malicious contract that modifies storage
        (bool success, ) = target.delegatecall(data);
        require(success, "Delegatecall failed");
        emit DelegateCallExecuted(target, data);
    }
    
    /// @notice VULNERABLE: Delegatecall to user-controlled implementation
    function executeOnImplementation(bytes calldata data) external payable {
        // VULNERABILITY: If attacker controls implementation, they control execution
        require(implementation != address(0), "No implementation set");
        (bool success, ) = implementation.delegatecall(data);
        require(success, "Delegatecall failed");
    }
    
    /// @notice Fallback with delegatecall - VULNERABLE
    fallback() external payable {
        // VULNERABILITY: Blindly delegates all calls to implementation
        address impl = implementation;
        require(impl != address(0), "No implementation");
        
        assembly {
            calldatacopy(0, 0, calldatasize())
            let result := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            
            switch result
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
    
    receive() external payable {}
}

/**
 * @title Malicious Implementation
 * @notice Exploits delegatecall to hijack storage
 */
contract MaliciousImplementation {
    // Storage layout must match VulnerableProxy for targeted attacks
    address public owner;      // slot 0
    address public implementation; // slot 1
    uint256 public value;      // slot 2
    
    /// @notice Malicious function that changes owner
    function pwn() external {
        owner = msg.sender;
    }
    
    /// @notice Another malicious function
    function setOwner(address newOwner) external {
        owner = newOwner;
    }
    
    /// @notice Drain funds
    function drain() external {
        payable(msg.sender).transfer(address(this).balance);
    }
}

/**
 * @title Library with State
 * @notice DANGEROUS: Library that modifies storage via delegatecall
 */
library VulnerableLibrary {
    // VULNERABILITY: Libraries should be stateless
    // When used with delegatecall, this can cause unexpected storage modifications
    
    function unsafeSetValue(uint256 slot, uint256 newValue) internal {
        assembly {
            sstore(slot, newValue)
        }
    }
}

/**
 * @title Contract Using Vulnerable Library
 */
contract LibraryUser {
    address public owner;
    uint256 public importantValue;
    
    constructor() {
        owner = msg.sender;
        importantValue = 100;
    }
    
    /// @notice VULNERABLE: Using library function that directly modifies storage
    function updateValue(uint256 slot, uint256 newValue) external {
        // VULNERABILITY: Attacker can modify any storage slot
        VulnerableLibrary.unsafeSetValue(slot, newValue);
    }
}