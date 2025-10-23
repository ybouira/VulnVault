// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title Secure Wallet with msg.sender Authentication
 * @notice Uses msg.sender instead of tx.origin for authentication
 */
contract SecureWalletMsgSender {
    address public owner;
    
    event Withdrawal(address indexed to, uint256 amount);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    
    modifier onlyOwner() {
        // SECURE: Uses msg.sender instead of tx.origin
        require(msg.sender == owner, "Not owner");
        _;
    }
    
    constructor() {
        owner = msg.sender;
    }
    
    function deposit() external payable {}
    
    /// @notice SECURE: Uses msg.sender for authentication
    function withdraw(address payable to, uint256 amount) external onlyOwner {
        require(to != address(0), "Invalid address");
        require(amount <= address(this).balance, "Insufficient balance");
        
        (bool success, ) = to.call{value: amount}("");
        require(success, "Transfer failed");
        
        emit Withdrawal(to, amount);
    }
    
    /// @notice SECURE: Transfer ownership with msg.sender
    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Invalid address");
        
        address previousOwner = owner;
        owner = newOwner;
        
        emit OwnershipTransferred(previousOwner, newOwner);
    }
    
    function getBalance() external view returns (uint256) {
        return address(this).balance;
    }
}

/**
 * @title Secure Multi-Sig Wallet
 * @notice Uses msg.sender for all authentication
 */
contract SecureMultiSig {
    address public owner1;
    address public owner2;
    
    struct Transaction {
        address to;
        uint256 amount;
        bool owner1Confirmed;
        bool owner2Confirmed;
        bool executed;
    }
    
    mapping(uint256 => Transaction) public transactions;
    uint256 public transactionCount;
    
    event TransactionCreated(uint256 indexed txId, address indexed to, uint256 amount);
    event TransactionConfirmed(uint256 indexed txId, address indexed owner);
    event TransactionExecuted(uint256 indexed txId);
    
    modifier onlyOwner() {
        // SECURE: msg.sender check
        require(msg.sender == owner1 || msg.sender == owner2, "Not owner");
        _;
    }
    
    constructor(address _owner1, address _owner2) {
        require(_owner1 != address(0) && _owner2 != address(0), "Invalid owners");
        require(_owner1 != _owner2, "Owners must be different");
        owner1 = _owner1;
        owner2 = _owner2;
    }
    
    function deposit() external payable {}
    
    /// @notice Create a transaction
    function createTransaction(address to, uint256 amount) external onlyOwner returns (uint256) {
        require(to != address(0), "Invalid address");
        
        uint256 txId = transactionCount++;
        transactions[txId] = Transaction({
            to: to,
            amount: amount,
            owner1Confirmed: false,
            owner2Confirmed: false,
            executed: false
        });
        
        emit TransactionCreated(txId, to, amount);
        return txId;
    }
    
    /// @notice SECURE: Confirm transaction using msg.sender
    function confirmTransaction(uint256 txId) external onlyOwner {
        Transaction storage txn = transactions[txId];
        require(!txn.executed, "Already executed");
        
        // SECURE: Using msg.sender for identification
        if (msg.sender == owner1) {
            require(!txn.owner1Confirmed, "Already confirmed");
            txn.owner1Confirmed = true;
        } else if (msg.sender == owner2) {
            require(!txn.owner2Confirmed, "Already confirmed");
            txn.owner2Confirmed = true;
        }
        
        emit TransactionConfirmed(txId, msg.sender);
    }
    
    /// @notice SECURE: Execute transaction with proper checks
    function executeTransaction(uint256 txId) external onlyOwner {
        Transaction storage txn = transactions[txId];
        require(!txn.executed, "Already executed");
        require(txn.owner1Confirmed && txn.owner2Confirmed, "Not enough confirmations");
        require(address(this).balance >= txn.amount, "Insufficient balance");
        
        txn.executed = true;
        
        (bool success, ) = txn.to.call{value: txn.amount}("");
        require(success, "Transfer failed");
        
        emit TransactionExecuted(txId);
    }
    
    function getBalance() external view returns (uint256) {
        return address(this).balance;
    }
}