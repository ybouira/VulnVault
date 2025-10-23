// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Secure Token with Overflow Protection
 * @notice Uses Solidity 0.8.x built-in overflow protection
 * @dev Solidity 0.8.0+ has automatic overflow/underflow checks
 */
contract SecureToken {
    string public name = "Secure Token";
    string public symbol = "SAFE";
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
    
    /// @notice Transfer tokens - SECURE with automatic overflow checks
    function transfer(address _to, uint256 _value) public returns (bool success) {
        require(_to != address(0), "Invalid address");
        require(balanceOf[msg.sender] >= _value, "Insufficient balance");
        
        // SECURE: Solidity 0.8.x automatically checks for overflow/underflow
        balanceOf[msg.sender] -= _value;
        balanceOf[_to] += _value;
        
        emit Transfer(msg.sender, _to, _value);
        return true;
    }
    
    /// @notice Approve spending - SECURE
    function approve(address _spender, uint256 _value) public returns (bool success) {
        require(_spender != address(0), "Invalid address");
        allowance[msg.sender][_spender] = _value;
        emit Approval(msg.sender, _spender, _value);
        return true;
    }
    
    /// @notice Transfer from another account - SECURE
    function transferFrom(address _from, address _to, uint256 _value) public returns (bool success) {
        require(_from != address(0), "Invalid from address");
        require(_to != address(0), "Invalid to address");
        require(balanceOf[_from] >= _value, "Insufficient balance");
        require(allowance[_from][msg.sender] >= _value, "Insufficient allowance");
        
        // All arithmetic operations are checked automatically
        balanceOf[_from] -= _value;
        balanceOf[_to] += _value;
        allowance[_from][msg.sender] -= _value;
        
        emit Transfer(_from, _to, _value);
        return true;
    }
    
    /// @notice Batch transfer - SECURE with proper checks
    function batchTransfer(address[] memory _recipients, uint256 _value) public returns (bool success) {
        require(_recipients.length > 0, "No recipients");
        require(_recipients.length <= 100, "Too many recipients");
        
        // SECURE: Calculate total with overflow protection
        uint256 totalAmount = _recipients.length * _value;
        require(balanceOf[msg.sender] >= totalAmount, "Insufficient balance");
        
        balanceOf[msg.sender] -= totalAmount;
        
        for (uint256 i = 0; i < _recipients.length; i++) {
            require(_recipients[i] != address(0), "Invalid recipient");
            balanceOf[_recipients[i]] += _value;
            emit Transfer(msg.sender, _recipients[i], _value);
        }
        
        return true;
    }
}