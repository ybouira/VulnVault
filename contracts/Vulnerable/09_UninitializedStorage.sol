// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Vulnerable Uninitialized Storage
 * @notice VULNERABLE to uninitialized storage pointer attacks
 * @dev DO NOT USE IN PRODUCTION
 */
contract VulnerableStorage {
    address public owner;
    uint256 public value;
    
    struct User {
        address addr;
        uint256 balance;
    }
    
    User[] public users;
    
    constructor() {
        owner = msg.sender;
        value = 100;
    }
    
    /// @notice VULNERABLE: Uninitialized storage pointer
    function addUser(address addr, uint256 balance) external {
        User memory newUser;
        // VULNERABILITY: In older Solidity, uninitialized storage
        // pointers could overwrite critical storage slots
        newUser.addr = addr;
        newUser.balance = balance;
        users.push(newUser);
    }
}