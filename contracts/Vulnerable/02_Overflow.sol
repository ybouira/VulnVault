// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6; // Using older version without built-in overflow protection

/**
 * @title Vulnerable Overflow/Underflow Contract
 * @notice This contract is INTENTIONALLY VULNERABLE to integer overflow/underflow
 * @dev DO NOT USE IN PRODUCTION
 * 
 * Vulnerability: Solidity < 0.8.0 doesn't have built-in overflow/underflow protection.
 * Arithmetic operations can wrap around, causing unexpected behavior.
 */
contract VulnerableToken {
    string public name = "Vulnerable Token";
    string public symbol = "VULN";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    
    constructor(uint256 _initialSupply) {
        totalSupply = _initialSupply;
        balanceOf[msg.sender] = _initialSupply;
    }
    
    /// @notice Transfer tokens - VULNERABLE TO UNDERFLOW
    function transfer(address _to, uint256 _value) public returns (bool success) {
        // VULNERABILITY: No check for underflow
        // If _value > balanceOf[msg.sender], this will underflow
        balanceOf[msg.sender] -= _value;
        balanceOf[_to] += _value;
        
        emit Transfer(msg.sender, _to, _value);
        return true;
    }
    
    /// @notice Approve spending - VULNERABLE TO OVERFLOW
    function approve(address _spender, uint256 _value) public returns (bool success) {
        allowance[msg.sender][_spender] = _value;
        emit Approval(msg.sender, _spender, _value);
        return true;
    }
    
    /// @notice Transfer from another account - VULNERABLE TO UNDERFLOW
    function transferFrom(address _from, address _to, uint256 _value) public returns (bool success) {
        // VULNERABILITY: No checks for underflow on any of these operations
        balanceOf[_from] -= _value;
        balanceOf[_to] += _value;
        allowance[_from][msg.sender] -= _value;
        
        emit Transfer(_from, _to, _value);
        return true;
    }
    
    /// @notice Batch transfer - VULNERABLE TO OVERFLOW
    function batchTransfer(address[] memory _recipients, uint256 _value) public returns (bool success) {
        uint256 totalAmount = _recipients.length * _value;
        
        // VULNERABILITY: totalAmount can overflow if _recipients.length * _value > type(uint256).max
        require(balanceOf[msg.sender] >= totalAmount, "Insufficient balance");
        
        balanceOf[msg.sender] -= totalAmount;
        
        for (uint256 i = 0; i < _recipients.length; i++) {
            balanceOf[_recipients[i]] += _value;
            emit Transfer(msg.sender, _recipients[i], _value);
        }
        
        return true;
    }
}