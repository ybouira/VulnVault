// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Secure Wallet with Proper Access Control
 * @notice Demonstrates proper access control patterns
 */
contract SecureWallet {
    address public owner;
    mapping(address => bool) public authorized;
    uint256 public withdrawalLimit = 1 ether;
    bool private initialized;
    
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event Withdrawal(address indexed to, uint256 amount);
    event AuthorizationChanged(address indexed user, bool status);
    
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    
    modifier onlyAuthorized() {
        require(authorized[msg.sender] || msg.sender == owner, "Not authorized");
        _;
    }
    
    constructor() {
        owner = msg.sender;
        authorized[msg.sender] = true;
        initialized = true;
    }
    
    function deposit() external payable {}
    
    /// @notice SECURE: Proper access control with onlyOwner modifier
    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Invalid address");
        address previousOwner = owner;
        owner = newOwner;
        authorized[newOwner] = true;
        emit OwnershipTransferred(previousOwner, newOwner);
    }
    
    /// @notice SECURE: Only owner can authorize
    function setAuthorization(address user, bool status) external onlyOwner {
        require(user != address(0), "Invalid address");
        authorized[user] = status;
        emit AuthorizationChanged(user, status);
    }
    
    /// @notice SECURE: Uses msg.sender instead of tx.origin
    function setWithdrawalLimit(uint256 newLimit) external onlyOwner {
        withdrawalLimit = newLimit;
    }
    
    /// @notice SECURE: Proper authorization check
    function withdraw(uint256 amount) external onlyAuthorized {
        require(amount <= withdrawalLimit, "Exceeds limit");
        require(address(this).balance >= amount, "Insufficient balance");
        
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
        
        emit Withdrawal(msg.sender, amount);
    }
    
    /// @notice SECURE: Protected initialization
    function initialize(address _owner) external {
        require(!initialized, "Already initialized");
        owner = _owner;
        authorized[_owner] = true;
        initialized = true;
    }
    
    function getBalance() external view returns (uint256) {
        return address(this).balance;
    }
}