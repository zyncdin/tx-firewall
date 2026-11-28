// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title TxFirewallAccount
/// @notice EIP-7702 EOA delegate & smart-account execution guard that enforces
///         on-chain post-conditions (balance deltas, protected tokens, ERC-20/NFT approvals)
///         and optional mandatory EIP-712 attestations from TxFirewall.
/// @dev Uses ERC-7201 namespaced storage to prevent storage collisions across EIP-7702 delegations
///      and EIP-1153 transient storage for reentrancy protection.
contract TxFirewallAccount {
    // ============================================================
    // Structs
    // ============================================================

    struct BalanceRule {
        address token; // address(0) = native ETH
        int256 minDelta; // Signed minimum allowed change: +X = receive >= X, -Y = lose <= Y, 0 = no net loss
    }

    struct ApprovalRule {
        address token;
        address spender;
        uint256 maxAllowance; // Post-execution allowance MUST be <= maxAllowance
    }

    struct NftApprovalRule {
        address collection;
        address operator;
        bool mustBeRevoked; // If true, isApprovedForAll(this, operator) MUST be false
    }

    struct PostConditions {
        uint64 deadline;
        uint64 maxBlock; // 0 = no block cap
        uint256 nonce; // Sequential nonce enforced for attested executions
        BalanceRule[] balances;
        ApprovalRule[] approvals;
        NftApprovalRule[] nftApprovals;
    }

    // ============================================================
    // Errors & Events
    // ============================================================

    error Unauthorized();
    error Reentrancy();
    error SelfCallForbidden();
    error DeadlineExpired(uint64 deadline, uint256 currentTimestamp);
    error MaxBlockExceeded(uint64 maxBlock, uint256 currentBlock);
    error InvalidNonce(uint256 expected, uint256 provided);
    error AttesterNotConfigured();
    error InvalidSignature();
    error BalanceReadFailed(address token);
    error AllowanceReadFailed(address token, address spender);
    error NftApprovalReadFailed(address collection, address operator);
    error BalancePostConditionFailed(address token, int256 actualDelta, int256 minDelta);
    error ProtectedTokenDrained(address token, uint256 preBalance, uint256 postBalance);
    error ApprovalPostConditionFailed(address token, address spender, uint256 actualAllowance, uint256 maxAllowance);
    error NftApprovalPostConditionFailed(address collection, address operator);

    event GuardedExecution(
        address indexed caller,
        address indexed target,
        uint256 value,
        uint256 nonce,
        bool attested
    );
    event SessionKeyUpdated(address indexed sessionKey, bool active);
    event AttesterUpdated(address indexed attester, bool requiredForOwner);
    event ProtectedTokensUpdated(uint256 count);

    // ============================================================
    // ERC-7201 Namespaced Storage + EIP-1153 Transient Lock
    // ============================================================

    /// @dev keccak256(abi.encode(uint256(keccak256("txfirewall.guard.storage.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT =
        0x79b0b1817156f3cb4e1727a9ec147a0781492c5412b711e614e3cc3c0a37de00;

    /// @dev EIP-1153 transient reentrancy guard slot
    bytes32 private constant LOCK_SLOT =
        0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f;

    struct GuardStorage {
        address owner; // Optional explicit owner for non-7702 standalone mode; address(this) is always owner in 7702
        address trustedAttester;
        bool requireAttestationForOwner;
        uint256 nonce;
        mapping(address => bool) sessionKeys;
        address[] protectedTokens;
    }

    // ============================================================
    // EIP-712 Type Hashes
    // ============================================================

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("TxFirewallAccount");
    bytes32 private constant VERSION_HASH = keccak256("1");

    bytes32 public constant EXECUTION_ATTESTATION_TYPEHASH = keccak256(
        "ExecutionAttestation(address account,address target,uint256 value,bytes32 dataHash,bytes32 postConditionsHash,uint256 nonce,uint64 deadline,uint64 maxBlock)"
    );

    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @dev Deployment self-address and deployer used to prevent EIP-7702 initialization front-running.
    address private immutable SELF = address(this);
    address private immutable DEPLOYER = msg.sender;

    // ============================================================
    // Modifiers & Storage Accessor
    // ============================================================

    function _store() private pure returns (GuardStorage storage s) {
        bytes32 slot = STORAGE_SLOT;
        assembly {
            s.slot := slot
        }
    }

    modifier nonReentrant() {
        assembly {
            if tload(LOCK_SLOT) {
                // Reentrancy()
                mstore(0x00, 0xab143c06)
                revert(0x1c, 0x04)
            }
            tstore(LOCK_SLOT, 1)
        }
        _;
        assembly {
            tstore(LOCK_SLOT, 0)
        }
    }

    modifier onlyOwner() {
        GuardStorage storage s = _store();
        if (msg.sender != address(this) && (s.owner == address(0) || msg.sender != s.owner)) {
            revert Unauthorized();
        }
        _;
    }

    receive() external payable {}

    // ============================================================
    // Owner Configuration (Never callable by agent sessionKey!)
    // ============================================================

    /// @notice One-time initializer.
    ///         - In EIP-7702 delegated EOA mode (address(this) != SELF): ONLY the EOA itself (msg.sender == address(this)) can initialize.
    ///         - In standalone mode (address(this) == SELF): ONLY DEPLOYER or address(this) can initialize once.
    function initialize(address initialOwner, address attester, address initialSessionKey) external {
        GuardStorage storage s = _store();
        if (s.owner != address(0) || s.trustedAttester != address(0)) {
            revert Unauthorized();
        }
        if (address(this) != SELF) {
            if (msg.sender != address(this)) revert Unauthorized();
        } else {
            if (msg.sender != DEPLOYER && msg.sender != address(this)) revert Unauthorized();
        }
        s.owner = initialOwner;
        s.trustedAttester = attester;
        if (initialSessionKey != address(0)) {
            s.sessionKeys[initialSessionKey] = true;
            emit SessionKeyUpdated(initialSessionKey, true);
        }
        emit AttesterUpdated(attester, false);
    }

    function setTrustedAttester(address attester, bool requireForOwner) external onlyOwner {
        GuardStorage storage s = _store();
        s.trustedAttester = attester;
        s.requireAttestationForOwner = requireForOwner;
        emit AttesterUpdated(attester, requireForOwner);
    }

    function setSessionKey(address sessionKey, bool active) external onlyOwner {
        _store().sessionKeys[sessionKey] = active;
        emit SessionKeyUpdated(sessionKey, active);
    }

    function setProtectedTokens(address[] calldata tokens) external onlyOwner {
        GuardStorage storage s = _store();
        delete s.protectedTokens;
        for (uint256 i = 0; i < tokens.length; i++) {
            s.protectedTokens.push(tokens[i]);
        }
        emit ProtectedTokensUpdated(tokens.length);
    }

    // ============================================================
    // View Helpers
    // ============================================================

    function owner() external view returns (address) {
        return _store().owner;
    }

    function trustedAttester() external view returns (address) {
        return _store().trustedAttester;
    }

    function nonce() external view returns (uint256) {
        return _store().nonce;
    }

    function isSessionKey(address key) external view returns (bool) {
        return _store().sessionKeys[key];
    }

    function getProtectedTokens() external view returns (address[] memory) {
        return _store().protectedTokens;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this))
        );
    }

    function hashPostConditions(PostConditions calldata pc) public pure returns (bytes32) {
        return keccak256(abi.encode(pc));
    }

    function computeAttestationDigest(
        address target,
        uint256 value,
        bytes calldata data,
        PostConditions calldata pc
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                EXECUTION_ATTESTATION_TYPEHASH,
                address(this),
                target,
                value,
                keccak256(data),
                hashPostConditions(pc),
                pc.nonce,
                pc.deadline,
                pc.maxBlock
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    // ============================================================
    // Core Guarded Execution Entrypoints
    // ============================================================

    /// @notice Mandatory-attestation execution entrypoint used by agent session keys
    ///         (or by owner when attestation enforcement is active).
    function executeBound(
        address target,
        uint256 value,
        bytes calldata data,
        PostConditions calldata pc,
        bytes calldata attesterSig
    ) external payable nonReentrant returns (bytes memory result) {
        GuardStorage storage s = _store();
        bool callerIsOwner = (msg.sender == address(this) || (s.owner != address(0) && msg.sender == s.owner));
        bool callerIsSession = s.sessionKeys[msg.sender];
        if (!callerIsOwner && !callerIsSession) revert Unauthorized();

        // Agent session key can NEVER call self (prevents disabling guard or swapping attester)
        if (!callerIsOwner && target == address(this)) revert SelfCallForbidden();

        // Enforce deadline, maxBlock, sequential nonce, and fresh EIP-712 TxFirewall attestation
        _checkFreshness(pc.deadline, pc.maxBlock);
        if (s.trustedAttester == address(0)) revert AttesterNotConfigured();
        if (pc.nonce != s.nonce) revert InvalidNonce(s.nonce, pc.nonce);
        s.nonce = pc.nonce + 1;

        bytes32 digest = computeAttestationDigest(target, value, data, pc);
        if (_recoverSigner(digest, attesterSig) != s.trustedAttester) {
            revert InvalidSignature();
        }

        result = _executeAndAssert(target, value, data, pc, s.protectedTokens);
        emit GuardedExecution(msg.sender, target, value, pc.nonce, true);
    }

    /// @notice Permissionless self-enforced post-condition execution for owner / self-delegated EIP-7702 EOAs
    ///         when requireAttestationForOwner is false. Guarantees simulation outcomes on-chain without needing a signature.
    function executeWithPostConditions(
        address target,
        uint256 value,
        bytes calldata data,
        PostConditions calldata pc
    ) external payable nonReentrant onlyOwner returns (bytes memory result) {
        GuardStorage storage s = _store();
        if (s.requireAttestationForOwner) revert Unauthorized();
        _checkFreshness(pc.deadline, pc.maxBlock);

        result = _executeAndAssert(target, value, data, pc, s.protectedTokens);
        emit GuardedExecution(msg.sender, target, value, pc.nonce, false);
    }

    // ============================================================
    // Internal Snapshot, Execution & Atomic Post-Condition Engine
    // ============================================================

    function _checkFreshness(uint64 deadline, uint64 maxBlock) private view {
        if (deadline != 0 && block.timestamp > deadline) {
            revert DeadlineExpired(deadline, block.timestamp);
        }
        if (maxBlock != 0 && block.number > maxBlock) {
            revert MaxBlockExceeded(maxBlock, block.number);
        }
    }

    function _executeAndAssert(
        address target,
        uint256 value,
        bytes calldata data,
        PostConditions calldata pc,
        address[] storage protectedTokens
    ) private returns (bytes memory result) {
        // 1. Snapshot explicit BalanceRule tokens
        uint256 bLen = pc.balances.length;
        uint256[] memory preBalances = new uint256[](bLen);
        for (uint256 i = 0; i < bLen; i++) {
            preBalances[i] = _readBalance(pc.balances[i].token);
        }

        // 2. Snapshot owner-protected tokens (must NOT decrease unless explicitly bounded in pc.balances)
        uint256 pLen = protectedTokens.length;
        uint256[] memory preProtected = new uint256[](pLen);
        bool[] memory protectedCovered = new bool[](pLen);
        for (uint256 i = 0; i < pLen; i++) {
            address pTok = protectedTokens[i];
            for (uint256 j = 0; j < bLen; j++) {
                if (pc.balances[j].token == pTok) {
                    protectedCovered[i] = true;
                    break;
                }
            }
            if (!protectedCovered[i]) {
                preProtected[i] = _readBalance(pTok);
            }
        }

        // 3. Execute underlying call
        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(result, 0x20), mload(result))
            }
        }

        // 4. Enforce explicit BalanceRules
        for (uint256 i = 0; i < bLen; i++) {
            uint256 postBal = _readBalance(pc.balances[i].token);
            int256 delta = _signedDelta(postBal, preBalances[i]);
            if (delta < pc.balances[i].minDelta) {
                revert BalancePostConditionFailed(pc.balances[i].token, delta, pc.balances[i].minDelta);
            }
        }

        // 5. Enforce untouched protected tokens did not silently drain
        for (uint256 i = 0; i < pLen; i++) {
            if (!protectedCovered[i]) {
                address pTok = protectedTokens[i];
                uint256 postBal = _readBalance(pTok);
                if (postBal < preProtected[i]) {
                    revert ProtectedTokenDrained(pTok, preProtected[i], postBal);
                }
            }
        }

        // 6. Enforce ERC-20 ApprovalRules
        uint256 aLen = pc.approvals.length;
        for (uint256 i = 0; i < aLen; i++) {
            ApprovalRule calldata rule = pc.approvals[i];
            uint256 actual = _readAllowance(rule.token, rule.spender);
            if (actual > rule.maxAllowance) {
                revert ApprovalPostConditionFailed(rule.token, rule.spender, actual, rule.maxAllowance);
            }
        }

        // 7. Enforce ERC-721 / ERC-1155 ApprovalForAll rules
        uint256 nLen = pc.nftApprovals.length;
        for (uint256 i = 0; i < nLen; i++) {
            NftApprovalRule calldata nRule = pc.nftApprovals[i];
            if (nRule.mustBeRevoked && _readIsApprovedForAll(nRule.collection, nRule.operator)) {
                revert NftApprovalPostConditionFailed(nRule.collection, nRule.operator);
            }
        }
    }

    function _readBalance(address token) private view returns (uint256) {
        if (token == address(0)) return address(this).balance;
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, address(this)));
        if (!ok || ret.length < 32) revert BalanceReadFailed(token);
        return abi.decode(ret, (uint256));
    }

    function _readAllowance(address token, address spender) private view returns (uint256) {
        (bool ok, bytes memory ret) =
            token.staticcall(abi.encodeWithSelector(0xdd62ed3e, address(this), spender));
        if (!ok || ret.length < 32) revert AllowanceReadFailed(token, spender);
        return abi.decode(ret, (uint256));
    }

    function _readIsApprovedForAll(address collection, address operator) private view returns (bool) {
        (bool ok, bytes memory ret) =
            collection.staticcall(abi.encodeWithSelector(0xe985e9c5, address(this), operator));
        if (!ok || ret.length < 32) revert NftApprovalReadFailed(collection, operator);
        return abi.decode(ret, (bool));
    }

    function _signedDelta(uint256 postVal, uint256 preVal) private pure returns (int256) {
        if (postVal >= preVal) {
            uint256 diff = postVal - preVal;
            require(diff <= uint256(type(int256).max), "DELTA_OVERFLOW");
            return int256(diff);
        } else {
            uint256 diff = preVal - postVal;
            require(diff <= uint256(type(int256).max), "DELTA_UNDERFLOW");
            return -int256(diff);
        }
    }

    function _recoverSigner(bytes32 digest, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) revert InvalidSignature();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) revert InvalidSignature();
        if (uint256(s) > SECP256K1_HALF_N) revert InvalidSignature();
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidSignature();
        return signer;
    }
}
