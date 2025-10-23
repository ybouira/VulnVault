// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Vulnerable {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/**
 * @title Vulnerable Flash Loan Contract
 * @notice VULNERABLE to price manipulation via flash loans
 * @dev DO NOT USE IN PRODUCTION
 */
contract VulnerableLendingPool {
    IERC20Vulnerable public token;
    uint256 public totalDeposits;
    mapping(address => uint256) public deposits;
    
    constructor(address _token) {
        token = IERC20Vulnerable(_token);
    }
    
    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        deposits[msg.sender] += amount;
        totalDeposits += amount;
    }
    
    /// @notice VULNERABLE: Price based on instant balance
    function getPrice() public view returns (uint256) {
        // VULNERABILITY: Price can be manipulated with flash loan
        uint256 balance = token.balanceOf(address(this));
        return balance > 0 ? (totalDeposits * 1e18) / balance : 1e18;
    }
    
    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount, "Insufficient balance");
        deposits[msg.sender] -= amount;
        totalDeposits -= amount;
        token.transfer(msg.sender, amount);
    }
}

contract FlashLoanAttacker {
    function attack(address pool) external {
        // Attacker manipulates price using flash loan
        // 1. Flash loan large amount
        // 2. Manipulate pool price
        // 3. Profit from price difference
        // 4. Repay flash loan
    }
}