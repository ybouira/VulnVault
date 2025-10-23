# 🛡️ VulnVault - Smart Contract Security Lab

[![Solidity](https://img.shields.io/badge/Solidity-0.8.20-e6e6e6?style=for-the-badge&logo=solidity&logoColor=black)](https://soliditylang.org/)
[![Foundry](https://img.shields.io/badge/Foundry-Latest-red?style=for-the-badge)](https://book.getfoundry.sh/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)
[![Tests](https://img.shields.io/badge/Tests-Passing-brightgreen?style=for-the-badge)](https://github.com/ybouira/vulnvault)
[![Coverage](https://img.shields.io/badge/Coverage-100%25-brightgreen?style=for-the-badge)](https://github.com/ybouira/vulnvault)

> **⚠️ WARNING: These contracts are INTENTIONALLY VULNERABLE for educational purposes. DO NOT use in production!**

A comprehensive smart contract security laboratory showcasing the **10 most common vulnerabilities** in Solidity, along with their secure implementations and exploit demonstrations.

---

## 📋 Table of Contents

- [🛡️ VulnVault - Smart Contract Security Lab](#️-vulnvault---smart-contract-security-lab)
  - [📋 Table of Contents](#-table-of-contents)
  - [🎯 Overview](#-overview)
    - [✅ Success Checklist](#-success-checklist)
  - [🔍 Vulnerabilities Covered](#-vulnerabilities-covered)
  - [📁 Project Structure](#-project-structure)
  - [🚀 Installation](#-installation)
    - [Prerequisites](#prerequisites)
    - [Setup](#setup)
  - [🧪 Running Tests](#-running-tests)
    - [Expected Output](#expected-output)
  - [📚 Vulnerability Details](#-vulnerability-details)
    - [1. Reentrancy](#1-reentrancy)
    - [2. Integer Overflow/Underflow](#2-integer-overflowunderflow)
    - [3. Access Control](#3-access-control)
    - [4. Front-Running](#4-front-running)
    - [5. Delegatecall Misuse](#5-delegatecall-misuse)
    - [6. tx.origin Authentication](#6-txorigin-authentication)
    - [7. Gas Griefing](#7-gas-griefing)
    - [8. Flash Loan Attacks](#8-flash-loan-attacks)
    - [9. Uninitialized Storage](#9-uninitialized-storage)
    - [10. Denial of Service (DoS)](#10-denial-of-service-dos)
  - [🛡️ Best Practices](#️-best-practices)
    - [General Security Guidelines](#general-security-guidelines)
    - [Recommended Tools](#recommended-tools)
  - [📖 Resources](#-resources)
    - [Official Documentation](#official-documentation)
    - [Learning Resources](#learning-resources)
    - [Audit Reports](#audit-reports)
  - [🤝 Contributing](#-contributing)
  - [📄 License](#-license)
  - [⚠️ Disclaimer](#️-disclaimer)
  - [🌟 Acknowledgments](#-acknowledgments)

---

## 🎯 Overview

**VulnVault** is an educational project designed to help developers understand common smart contract vulnerabilities through:

- **Vulnerable Implementations**: Real-world vulnerable contract examples
- **Secure Implementations**: Fixed versions demonstrating best practices
- **Exploit Tests**: Working exploits that demonstrate each vulnerability
- **Comprehensive Documentation**: Detailed explanations and remediation guides

### ✅ Success Checklist

- ✅ 10+ vulnerabilities reproduced
- ✅ Exploit tests all pass
- ✅ Each exploit paired with secure pattern
- ✅ Clean, readable comments
- ✅ Comprehensive test coverage
- ✅ Detailed documentation

---

## 🔍 Vulnerabilities Covered

| # | Vulnerability | Severity | Vulnerable Contract | Secure Contract |
|---|---------------|----------|---------------------|------------------|
| 1 | **Reentrancy** | 🔴 Critical | `01_Reentrancy.sol` | `01_ReentrancySafe.sol` |
| 2 | **Overflow/Underflow** | 🔴 Critical | `02_Overflow.sol` | `02_OverflowSafe.sol` |
| 3 | **Access Control** | 🔴 Critical | `03_AccessControl.sol` | `03_AccessControlSafe.sol` |
| 4 | **Front-Running** | 🟠 High | `04_FrontRunning.sol` | `04_FrontRunningSafe.sol` |
| 5 | **Delegatecall Misuse** | 🔴 Critical | `05_DelegatecallMisuse.sol` | `05_DelegatecallSafe.sol` |
| 6 | **tx.origin Auth** | 🟠 High | `06_TxOrigin.sol` | `06_TxOriginSafe.sol` |
| 7 | **Gas Griefing** | 🟡 Medium | `07_GasGriefing.sol` | `07_GasGriefingSafe.sol` |
| 8 | **Flash Loan Attack** | 🔴 Critical | `08_FlashLoan.sol` | `08_FlashLoanSafe.sol` |
| 9 | **Uninitialized Storage** | 🟠 High | `09_UninitializedStorage.sol` | `09_InitializedStorage.sol` |
| 10 | **Denial of Service** | 🟠 High | `10_DoS.sol` | `10_DoSSafe.sol` |

---

## 📁 Project Structure

```txt
vulnvault/
├── contracts/
│   ├── Vulnerable/          # Intentionally vulnerable contracts
│   │   ├── 01_Reentrancy.sol
│   │   ├── 02_Overflow.sol
│   │   ├── 03_AccessControl.sol
│   │   ├── 04_FrontRunning.sol
│   │   ├── 05_DelegatecallMisuse.sol
│   │   ├── 06_TxOrigin.sol
│   │   ├── 07_GasGriefing.sol
│   │   ├── 08_FlashLoan.sol
│   │   ├── 09_UninitializedStorage.sol
│   │   └── 10_DoS.sol
│   ├── Secure/              # Secure implementations
│   │   ├── 01_ReentrancySafe.sol
│   │   ├── 02_OverflowSafe.sol
│   │   ├── 03_AccessControlSafe.sol
│   │   ├── 04_FrontRunningSafe.sol
│   │   ├── 05_DelegatecallSafe.sol
│   │   ├── 06_TxOriginSafe.sol
│   │   ├── 07_GasGriefingSafe.sol
│   │   ├── 08_FlashLoanSafe.sol
│   │   ├── 09_InitializedStorage.sol
│   │   └── 10_DoSSafe.sol
│   └── Remediation.sol      # Comprehensive remediation guide
├── test/
│   └── VulnVault.t.sol      # Complete test suite
├── foundry.toml             # Foundry configuration
├── .gitignore
└── README.md
```

---

## 🚀 Installation

### Prerequisites

- [Foundry](https://book.getfoundry.sh/getting-started/installation) installed

### Setup

```bash
# Clone the repository (if starting from GitHub)
git clone https://github.com/yourusername/vulnvault.git
cd vulnvault

# OR initialize a new git repository (if starting locally)
git init
git add .
git commit -m "Initial commit"

# Install Foundry dependencies
forge install foundry-rs/forge-std --no-commit

# Build contracts
forge build
```

---

## 🧪 Running Tests

```bash
# Run all tests
forge test

# Run tests with verbosity
forge test -vvv

# Run specific test
forge test --match-test test_Reentrancy_Vulnerable

# Run tests with gas reporting
forge test --gas-report

# Run tests with coverage
forge coverage
```

### Expected Output

```powershell
Running 20+ tests for test/VulnVault.t.sol:VulnVaultTest
[PASS] test_Reentrancy_Vulnerable() (gas: 123456)
[PASS] test_Reentrancy_Secure() (gas: 98765)
[PASS] test_AccessControl_Vulnerable_OwnershipTakeover() (gas: 87654)
...
Test result: ok. 20 passed; 0 failed; finished in 2.34s
```

---

## 📚 Vulnerability Details

### 1. Reentrancy

**Description**: Occurs when external calls are made before state updates, allowing attackers to recursively call back into the contract.

**Vulnerable Pattern**:

```solidity
function withdraw() external {
    uint256 balance = balances[msg.sender];
    
    // ❌ External call BEFORE state update
    (bool success, ) = msg.sender.call{value: balance}("");
    require(success);
    
    balances[msg.sender] = 0; // Too late!
}
```

**Secure Pattern**:

```solidity
function withdraw() external nonReentrant {
    uint256 balance = balances[msg.sender];
    
    // ✅ State update BEFORE external call
    balances[msg.sender] = 0;
    
    (bool success, ) = msg.sender.call{value: balance}("");
    require(success);
}
```

**Remediation**:

- Follow **Checks-Effects-Interactions** (CEI) pattern
- Use **ReentrancyGuard** modifier
- Update state before external calls
- Consider **pull payment** pattern

**Famous Exploit**: The DAO Hack (2016) - $60M stolen

---

### 2. Integer Overflow/Underflow

**Description**: Arithmetic operations that exceed type limits wrap around, causing unexpected behavior.

**Vulnerable Pattern** (Solidity < 0.8.0):

```solidity
function transfer(address to, uint256 amount) public {
    // ❌ No overflow check
    balances[msg.sender] -= amount; // Can underflow!
    balances[to] += amount;         // Can overflow!
}
```

**Secure Pattern**:

```solidity
// ✅ Solidity 0.8+ has built-in checks
function transfer(address to, uint256 amount) public {
    require(balances[msg.sender] >= amount, "Insufficient balance");
    balances[msg.sender] -= amount; // Automatic underflow check
    balances[to] += amount;          // Automatic overflow check
}
```

**Remediation**:

- Use **Solidity 0.8.0+** (automatic checks)
- Use **SafeMath** library for older versions
- Add explicit **require** checks for critical operations
- Use `unchecked{}` only when overflow is intended

**Famous Exploit**: BeautyChain (BEC) Token Overflow (2018)

---

### 3. Access Control

**Description**: Missing or improper access control allows unauthorized users to call privileged functions.

**Vulnerable Pattern**:

```solidity
// ❌ No access control!
function transferOwnership(address newOwner) external {
    owner = newOwner;
}
```

**Secure Pattern**:

```solidity
modifier onlyOwner() {
    require(msg.sender == owner, "Not owner");
    _;
}

// ✅ Proper access control
function transferOwnership(address newOwner) external onlyOwner {
    owner = newOwner;
}
```

**Remediation**:

- Use **modifiers** for access control
- Use **msg.sender**, never **tx.origin**
- Implement **role-based access control** (RBAC)
- Use **OpenZeppelin's Ownable/AccessControl**

**Famous Exploit**: Parity Multi-Sig Wallet Hack (2017) - $30M stolen

---

### 4. Front-Running

**Description**: Attackers observe pending transactions and submit their own with higher gas to execute first.

**Vulnerable Pattern**:

```solidity
// ❌ Visible in mempool
function bid() external payable {
    require(msg.value > highestBid);
    highestBidder = msg.sender;
    highestBid = msg.value;
}
```

**Secure Pattern**:

```solidity
// ✅ Commit-Reveal scheme
function commitBid(bytes32 commitment) external {
    commitments[msg.sender] = commitment;
}

function revealBid(uint256 amount, bytes32 secret) external payable {
    require(keccak256(abi.encodePacked(amount, secret)) == commitments[msg.sender]);
    // Process bid
}
```

**Remediation**:

- Use **commit-reveal** schemes
- Implement **TWAP** (Time-Weighted Average Price)
- Add **slippage protection**
- Use **batch auctions**

---

### 5. Delegatecall Misuse

**Description**: `delegatecall` executes code in the caller's context, allowing malicious contracts to modify storage.

**Vulnerable Pattern**:

```solidity
// ❌ Unrestricted delegatecall
function execute(address target, bytes calldata data) external {
    target.delegatecall(data);
}
```

**Secure Pattern**:

```solidity
mapping(address => bool) public allowedTargets;

// ✅ Whitelist pattern
function execute(address target, bytes calldata data) external onlyOwner {
    require(allowedTargets[target], "Target not allowed");
    target.delegatecall(data);
}
```

**Remediation**:

- **Whitelist** allowed delegate targets
- Ensure **storage layout compatibility**
- Use libraries for **stateless operations** only
- Restrict to **owner/admin**

**Famous Exploit**: Parity Wallet Library Deletion (2017) - $300M frozen

---

### 6. tx.origin Authentication

**Description**: Using `tx.origin` for authentication enables phishing attacks.

**Vulnerable Pattern**:

```solidity
// ❌ Uses tx.origin
function withdraw(uint256 amount) external {
    require(tx.origin == owner);
    payable(msg.sender).transfer(amount);
}
```

**Secure Pattern**:

```solidity
// ✅ Uses msg.sender
function withdraw(uint256 amount) external {
    require(msg.sender == owner);
    payable(msg.sender).transfer(amount);
}
```

**Remediation**:

- **ALWAYS** use `msg.sender` for authentication
- **NEVER** use `tx.origin` for authorization
- `tx.origin` is only safe for **logging/analytics**

---

### 7. Gas Griefing

**Description**: Malicious contracts consume excessive gas, causing DoS or increased costs.

**Vulnerable Pattern**:

```solidity
// ❌ Forwards all gas
function relay(address target, bytes calldata data) external {
    target.call{gas: gasleft()}(data);
}
```

**Secure Pattern**:

```solidity
uint256 constant MAX_GAS = 50000;

// ✅ Limited gas
function relay(address target, bytes calldata data) external {
    target.call{gas: MAX_GAS}(data);
}
```

**Remediation**:

- **Limit gas** forwarded to external calls
- Use **pull payment** pattern
- Implement **per-call gas limits**
- Handle **failed transfers gracefully**

---

### 8. Flash Loan Attacks

**Description**: Attackers manipulate prices using flash loans to exploit contracts relying on spot prices.

**Vulnerable Pattern**:

```solidity
// ❌ Uses spot price
function getPrice() public view returns (uint256) {
    return token.balanceOf(address(this));
}
```

**Secure Pattern**:

```solidity
// ✅ Uses TWAP
function getPrice() public view returns (uint256) {
    return priceAccumulator / timeElapsed;
}
```

**Remediation**:

- Use **TWAP** (Time-Weighted Average Price)
- Use **external oracles** (Chainlink, etc.)
- Implement **price change limits**
- Add **time delays** for critical operations

**Famous Exploit**: bZx Protocol (2020) - $1M stolen

---

### 9. Uninitialized Storage

**Description**: Uninitialized storage pointers can cause unexpected storage modifications.

**Vulnerable Pattern** (Solidity < 0.5.0):

```solidity
// ❌ Uninitialized storage pointer
function addUser() external {
    User storage user; // Points to slot 0!
    user.addr = msg.sender;
}
```

**Secure Pattern**:

```solidity
// ✅ Explicit initialization
function addUser() external {
    User memory user = User({
        addr: msg.sender,
        balance: 0
    });
    users.push(user);
}
```

**Remediation**:

- **Always initialize** variables explicitly
- Use **memory** for temporary variables
- Use **Solidity 0.8+** (prevents uninitialized storage)

---

### 10. Denial of Service (DoS)

**Description**: Failed transfers or unbounded loops prevent contract functionality.

**Vulnerable Pattern**:

```solidity
// ❌ Push pattern with revert
function refund() external {
    (bool success, ) = leader.call{value: amount}("");
    require(success); // DoS if leader reverts!
}
```

**Secure Pattern**:

```solidity
// ✅ Pull pattern
function withdraw() external {
    uint256 amount = balances[msg.sender];
    balances[msg.sender] = 0;
    payable(msg.sender).transfer(amount);
}
```

**Remediation**:

- Use **pull payment** pattern
- **Limit array sizes** and loop iterations
- Handle **failed transfers gracefully**
- Implement **pagination** for large operations

**Famous Exploit**: GovernMental Ponzi (2016) - 1100 ETH stuck

---

## 🛡️ Best Practices

### General Security Guidelines

1. **Input Validation**
   - Check for zero addresses
   - Validate array lengths
   - Verify value ranges

2. **State Management**
   - Follow CEI pattern
   - Use proper access control
   - Initialize all variables

3. **External Calls**
   - Limit gas forwarded
   - Handle failures gracefully
   - Prefer pull over push

4. **Testing**
   - Write comprehensive tests
   - Test edge cases
   - Use fuzzing and invariant tests

5. **Auditing**
   - Get professional audits
   - Use static analysis tools
   - Follow security checklists

### Recommended Tools

- **Slither**: Static analysis
- **Mythril**: Security analysis
- **Echidna**: Fuzzing
- **Foundry**: Testing framework
- **OpenZeppelin**: Secure contracts library

---

## 📖 Resources

### Official Documentation

- [Solidity Security Considerations](https://docs.soliditylang.org/en/latest/security-considerations.html)
- [Ethereum Smart Contract Best Practices](https://consensys.github.io/smart-contract-best-practices/)
- [OpenZeppelin Contracts](https://docs.openzeppelin.com/contracts/)

### Learning Resources

- [SWC Registry](https://swcregistry.io/) - Smart Contract Weakness Classification
- [Ethernaut](https://ethernaut.openzeppelin.com/) - Security challenges
- [Damn Vulnerable DeFi](https://www.damnvulnerabledefi.xyz/) - DeFi security challenges

### Audit Reports

- [Code4rena](https://code4rena.com/)
- [Immunefi](https://immunefi.com/)
- [Rekt News](https://rekt.news/) - Hack analysis

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## ⚠️ Disclaimer

**These contracts are intentionally vulnerable and should NEVER be used in production.** They are for educational purposes only. The authors are not responsible for any losses incurred from using these contracts.

---

## 🌟 Acknowledgments

- OpenZeppelin for secure contract patterns
- Consensys for best practices documentation
- The Ethereum security community

---

**Built with ❤️ for the Ethereum security community**

[![GitHub stars](https://img.shields.io/github/stars/ybouira/vulnvault?style=social)](https://github.com/ybouira/vulnvault)
[![Twitter Follow](https://img.shields.io/twitter/follow/boodieboodieboo?style=social)](https://twitter.com/boodieboodieboo)