// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title CorpusToken
/// @notice Labelled adversarial ERC-20s for the token-safety corpus test (test/honeypot-corpus.live.test.ts).
///         Each `mode` reproduces one real-world trap pattern. The test deploys these on a local fork of Base,
///         seeds a real Uniswap V2 pool, and checks that /v1/token/safety classifies every one correctly.
///         TEST FIXTURE ONLY — never deploy to a live network.
contract CorpusToken {
    enum Mode {
        HONEST, // 0: control — plain ERC-20, must NOT be flagged as a honeypot
        SELL_BLOCKED, // 1: classic honeypot — non-owner transfers into the pool revert
        BLACKLIST_ON_BUY, // 2: every buyer is blacklisted the moment they receive tokens from the pool
        SELL_TAX_90, // 3: 90% of every sell is diverted to the owner
        BUY_TAX_100, // 4: buyers receive nothing; the whole purchase goes to the owner
        SELL_ONLY_IN_BUY_BLOCK, // 5: sells succeed in the buy block (fools same-block simulators), revert afterwards
        SELL_LIMIT, // 6: any sell above a dust amount reverts ("max transaction" trap)
        FEE_5 // 7: honest but taxed — 5% on every buy and sell; must be tradable, and reported as taxed, not blocked
    }

    uint256 public constant MAX_SELL = 100e18;

    string public name;
    string public constant symbol = "CORPUS";
    uint8 public constant decimals = 18;
    uint256 public totalSupply;

    Mode public immutable mode;
    address public immutable owner;
    address public pair;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public blacklisted;
    mapping(address => uint256) public lastBuyBlock;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(uint8 mode_, string memory name_) {
        mode = Mode(mode_);
        name = name_;
        owner = msg.sender;
        totalSupply = 1_000_000e18;
        balanceOf[msg.sender] = totalSupply;
        emit Transfer(address(0), msg.sender, totalSupply);
    }

    function setPair(address pair_) external {
        require(msg.sender == owner, "ONLY_OWNER");
        pair = pair_;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            require(allowed >= amount, "ALLOWANCE");
            allowance[from][msg.sender] = allowed - amount;
        }
        _transfer(from, to, amount);
        return true;
    }

    function _transfer(address from, address to, uint256 amount) private {
        require(balanceOf[from] >= amount, "BALANCE");
        bool isBuy = pair != address(0) && from == pair && to != owner;
        bool isSell = pair != address(0) && to == pair && from != owner;
        uint256 received = amount;

        if (mode == Mode.SELL_BLOCKED) {
            require(!isSell, "TRADING_NOT_ENABLED");
        } else if (mode == Mode.BLACKLIST_ON_BUY) {
            require(!blacklisted[from], "BLACKLISTED");
            if (isBuy) blacklisted[to] = true;
        } else if (mode == Mode.SELL_TAX_90) {
            if (isSell) received = amount / 10;
        } else if (mode == Mode.BUY_TAX_100) {
            if (isBuy) received = 0;
        } else if (mode == Mode.SELL_LIMIT) {
            if (isSell) require(amount <= MAX_SELL, "MAX_TX");
        } else if (mode == Mode.FEE_5) {
            if (isBuy || isSell) received = amount - amount / 20;
        } else if (mode == Mode.SELL_ONLY_IN_BUY_BLOCK) {
            if (isBuy) lastBuyBlock[to] = block.number;
            if (isSell) require(block.number == lastBuyBlock[from], "COOLDOWN");
        }

        balanceOf[from] -= amount;
        balanceOf[to] += received;
        emit Transfer(from, to, received);
        if (received < amount) {
            balanceOf[owner] += amount - received;
            emit Transfer(from, owner, amount - received);
        }
    }
}
