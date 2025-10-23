// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Secure Bank with Reentrancy Protection
 * @notice This contract demonstrates proper reentrancy protection
 * @dev Uses Checks-Effects-Interactions pattern and ReentrancyGuard
 */
contract SecureBank {
    mapping(address => uint256) public balances;
    bool private locked;
    
    event Deposit(address indexed user, uint256 amount);
    event Withdrawal(address indexed user, uint256 amount);
    
    modifier nonReentrant() {
        require(!locked, "No reentrancy");
        locked = true;
        _;
        locked = false;
    }
    
    /// @notice Deposit ETH into the bank
    function deposit() external payable {
        balances[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }
    
    /// @notice Withdraw all deposited ETH - SECURE with CEI pattern
    function withdraw() external nonReentrant {
        uint256 balance = balances[msg.sender];
        require(balance > 0, "Insufficient balance");
        
        // SECURE: Update state BEFORE external call (Checks-Effects-Interactions)
        balances[msg.sender] = 0;
        
        // External call happens AFTER state update
        (bool success, ) = msg.sender.call{value: balance}("");
        require(success, "Transfer failed");
        
        emit Withdrawal(msg.sender, balance);
    }
    
    /// @notice Alternative secure withdrawal using pull pattern
    function withdrawPull() external {
        uint256 balance = balances[msg.sender];
        require(balance > 0, "Insufficient balance");
        
        balances[msg.sender] = 0;
        
        // Using transfer (limited gas) instead of call
        payable(msg.sender).transfer(balance);
        
        emit Withdrawal(msg.sender, balance);
    }
    
    function getBalance() external view returns (uint256) {
        return address(this).balance;
    }
}