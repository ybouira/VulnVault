// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Secure Proxy with Delegatecall Protection
 * @notice Demonstrates safe delegatecall patterns
 */
contract SecureProxy {
    address public owner;
    address public implementation;
    uint256 public value;
    mapping(address => bool) public allowedImplementations;
    
    event ImplementationUpdated(address indexed newImplementation);
    event DelegateCallExecuted(address indexed target, bytes data);
    
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    
    constructor() {
        owner = msg.sender;
    }
    
    /// @notice SECURE: Whitelist implementation contracts
    function addAllowedImplementation(address impl) external onlyOwner {
        require(impl != address(0), "Invalid address");
        allowedImplementations[impl] = true;
    }
    
    function removeAllowedImplementation(address impl) external onlyOwner {
        allowedImplementations[impl] = false;
    }
    
    /// @notice SECURE: Only owner can set implementation
    function setImplementation(address _implementation) external onlyOwner {
        require(allowedImplementations[_implementation], "Implementation not allowed");
        implementation = _implementation;
        emit ImplementationUpdated(_implementation);
    }
    
    /// @notice SECURE: Restricted delegatecall with whitelist
    function execute(address target, bytes calldata data) external payable onlyOwner {
        require(allowedImplementations[target], "Target not allowed");
        
        (bool success, bytes memory returnData) = target.delegatecall(data);
        require(success, string(returnData));
        
        emit DelegateCallExecuted(target, data);
    }
    
    /// @notice SECURE: Delegatecall only to approved implementation
    function executeOnImplementation(bytes calldata data) external payable onlyOwner {
        require(implementation != address(0), "No implementation");
        require(allowedImplementations[implementation], "Implementation not allowed");
        
        (bool success, bytes memory returnData) = implementation.delegatecall(data);
        require(success, string(returnData));
    }
    
    receive() external payable {}
}

/**
 * @title Secure Library Pattern
 * @notice Stateless library for safe usage
 */
library SecureLibrary {
    /// @notice SECURE: Pure function, no storage modification
    function safeAdd(uint256 a, uint256 b) internal pure returns (uint256) {
        return a + b;
    }
    
    /// @notice SECURE: View function, reads but doesn't modify
    function calculateFee(uint256 amount, uint256 feePercent) internal pure returns (uint256) {
        return (amount * feePercent) / 100;
    }
}