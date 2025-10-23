// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Secure Storage Initialization
 * @notice Properly initializes all storage variables
 */
contract SecureStorage {
    address public owner;
    uint256 public value;
    
    struct User {
        address addr;
        uint256 balance;
        bool exists;
    }
    
    User[] public users;
    mapping(address => uint256) public userIndex;
    
    event UserAdded(address indexed addr, uint256 balance);
    
    constructor() {
        owner = msg.sender;
        value = 100;
    }
    
    /// @notice SECURE: Properly initializes storage
    function addUser(address addr, uint256 balance) external {
        require(addr != address(0), "Invalid address");
        require(!userExists(addr), "User already exists");
        
        // SECURE: Explicitly initialize all fields
        User memory newUser = User({
            addr: addr,
            balance: balance,
            exists: true
        });
        
        users.push(newUser);
        userIndex[addr] = users.length - 1;
        
        emit UserAdded(addr, balance);
    }
    
    /// @notice Check if user exists
    function userExists(address addr) public view returns (bool) {
        if (users.length == 0) return false;
        uint256 index = userIndex[addr];
        return index < users.length && users[index].addr == addr;
    }
    
    /// @notice Get user by address
    function getUser(address addr) external view returns (User memory) {
        require(userExists(addr), "User does not exist");
        return users[userIndex[addr]];
    }
    
    /// @notice Update user balance
    function updateUserBalance(address addr, uint256 newBalance) external {
        require(msg.sender == owner, "Not owner");
        require(userExists(addr), "User does not exist");
        
        uint256 index = userIndex[addr];
        users[index].balance = newBalance;
    }
}

/**
 * @title Secure Upgradeable Contract
 * @notice Uses proper initialization pattern
 */
contract SecureUpgradeable {
    address public owner;
    uint256 public value;
    bool private initialized;
    
    event Initialized(address indexed owner);
    
    /// @notice SECURE: Initialization can only happen once
    function initialize(address _owner) external {
        require(!initialized, "Already initialized");
        require(_owner != address(0), "Invalid owner");
        
        owner = _owner;
        value = 100;
        initialized = true;
        
        emit Initialized(_owner);
    }
    
    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }
    
    modifier isInitialized() {
        require(initialized, "Not initialized");
        _;
    }
    
    function setValue(uint256 newValue) external onlyOwner isInitialized {
        value = newValue;
    }
}