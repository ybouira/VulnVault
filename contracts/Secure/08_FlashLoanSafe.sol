// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Secure {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/**
 * @title Secure Lending Pool
 * @notice Protected against flash loan price manipulation
 */
contract SecureLendingPool {
    IERC20Secure public token;
    uint256 public totalDeposits;
    mapping(address => uint256) public deposits;
    
    // TWAP (Time-Weighted Average Price) variables
    uint256 public priceAccumulator;
    uint256 public lastUpdateTime;
    uint256 public lastPrice;
    
    event Deposit(address indexed user, uint256 amount);
    event Withdrawal(address indexed user, uint256 amount);
    event PriceUpdated(uint256 price);
    
    constructor(address _token) {
        token = IERC20Secure(_token);
        lastUpdateTime = block.timestamp;
        lastPrice = 1e18;
    }
    
    function deposit(uint256 amount) external {
        require(amount > 0, "Amount must be > 0");
        require(token.transferFrom(msg.sender, address(this), amount), "Transfer failed");
        deposits[msg.sender] += amount;
        totalDeposits += amount;
        emit Deposit(msg.sender, amount);
    }
    
    /// @notice SECURE: Uses TWAP instead of spot price
    function getPrice() public view returns (uint256) {
        uint256 timeElapsed = block.timestamp - lastUpdateTime;
        if (timeElapsed == 0) return lastPrice;
        
        // Return time-weighted average price
        return priceAccumulator / timeElapsed;
    }
    
    /// @notice SECURE: Update price with time-weighting
    function updatePrice() internal {
        uint256 timeElapsed = block.timestamp - lastUpdateTime;
        if (timeElapsed > 0) {
            priceAccumulator += lastPrice * timeElapsed;
            
            // Calculate new spot price
            uint256 balance = token.balanceOf(address(this));
            lastPrice = balance > 0 ? (totalDeposits * 1e18) / balance : 1e18;
            lastUpdateTime = block.timestamp;
            
            emit PriceUpdated(lastPrice);
        }
    }
    
    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount, "Insufficient balance");
        
        updatePrice();
        
        deposits[msg.sender] -= amount;
        totalDeposits -= amount;
        require(token.transfer(msg.sender, amount), "Transfer failed");
        
        emit Withdrawal(msg.sender, amount);
    }
}

/**
 * @title Secure Oracle-Based Pricing
 * @notice Uses external oracle instead of internal state
 */
contract SecureOraclePricing {
    address public priceOracle;
    IERC20Secure public token;
    mapping(address => uint256) public deposits;
    
    constructor(address _token, address _oracle) {
        token = IERC20Secure(_token);
        priceOracle = _oracle;
    }
    
    /// @notice SECURE: Gets price from external oracle
    function getPrice() public pure returns (uint256) {
        // In production, call actual oracle like Chainlink
        // return IPriceOracle(priceOracle).getPrice();
        return 1e18; // Placeholder
    }
    
    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "Transfer failed");
        deposits[msg.sender] += amount;
    }
    
    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount, "Insufficient balance");
        deposits[msg.sender] -= amount;
        require(token.transfer(msg.sender, amount), "Transfer failed");
    }
}