// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title TxFirewallAccount
/// @notice EIP-7702 EOA delegate & smart-account execution guard that enforces:
///         1. On-chain post-conditions (balance deltas, ERC-20/NFT approvals, deadline, maxBlock)
///         2. Mandatory fresh EIP-712 TxFirewall attestations for agent session keys
///         3. Owner-controlled on-chain policy for session keys, closed by default:
///            - outflows are only allowed for assets that have a spend cap (covers native ETH, attested balance
///              rules, and direct transfer/transferFrom calls; add vault tokens to protectedTokens[] to prevent
///              indirect drains via routers/spenders)
///            - per-tx and rolling-24h spend caps (hourly buckets; any 24h span stays under the cap)
///            - approvals / operator grants only to owner-allowlisted spenders, and never non-zero on protectedTokens
///            - on capped / protected tokens only standard ERC-20 functions (plus owner-allowlisted selectors)
///              may be called, so a token's non-standard approval or admin function cannot be used as a side door
///            - optional target allowlist, non-overridable protectedTokens, owner-controlled allowWarnAttestations
///         4. ERC-1271 signature validation (so EIP-3009 / USDC permit / x402 payments still work on EIP-7702 EOAs);
///            a separate `owner` key must sign an account-bound wrapper hash, so its signatures cannot be replayed
///            across accounts that share an owner
///         5. ERC-721 / ERC-1155 token receiver hooks
/// @dev Uses ERC-7201 namespaced storage and EIP-1153 transient reentrancy lock.
///      NOTE: Security review / external audit is recommended before delegating high-value mainnet accounts.
contract TxFirewallAccount {
    // ============================================================
    // Structs
    // ============================================================

    struct BalanceRule {
        address token; // address(0) = native ETH
        int256 minDelta; // +X = receive >= X, -Y = lose <= Y, 0 = no net loss
    }

    struct ApprovalRule {
        address token;
        address spender;
        uint256 maxAllowance;
    }

    struct NftApprovalRule {
        address collection;
        address operator;
        bool mustBeRevoked;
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
    error TargetNotAllowed(address target);
    error PerTxSpendCapExceeded(address token, uint256 actualOutflow, uint256 cap);
    error DailySpendCapExceeded(address token, uint256 projectedSpent, uint256 dailyCap);
    error UncappedOutflow(address token, uint256 outflow);
    error SpenderNotAllowed(address spender);
    error MalformedApprovalCall();
    error RevocationNotEffective(address token, address spender);
    error TokenFunctionNotAllowed(address token, bytes4 selector);
    error ZeroAddress();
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
    error ProtectedTokenApprovalForbidden(address token, address spender);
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
    event PolicyUpdated(bool enforceTargetAllowlist, bool allowWarnAttestations);
    event TargetAllowlistUpdated(address indexed target, bool allowed);
    event SpendCapUpdated(address indexed token, uint256 perTxCap, uint256 dailyCap);
    event SpenderAllowlistUpdated(address indexed spender, bool allowed);
    event UncappedOutflowsUpdated(bool allowed);
    event TokenFunctionAllowlistUpdated(address indexed token, bytes4 indexed selector, bool allowed);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    // ============================================================
    // ERC-7201 Namespaced Storage + EIP-1153 Transient Lock
    // ============================================================

    /// @dev keccak256(abi.encode(uint256(keccak256("txfirewall.guard.storage.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT =
        0xbf577e3960381831a158ea85b1e98c8d1678c4a5352f8ab918f60769474c7500;

    /// @dev EIP-1153 transient reentrancy guard slot: keccak256("txfirewall.guard.lock.v1")
    bytes32 private constant LOCK_SLOT =
        0x28ac337947792902882ae0510e247c412f2c06a0fbe7abe1ed51c44b95e18444;

    struct GuardStorage {
        address owner; // Optional explicit owner for standalone mode; address(this) is always owner in EIP-7702
        address trustedAttester;
        bool requireAttestationForOwner;
        uint256 nonce;
        mapping(address => bool) sessionKeys;
        address[] protectedTokens;
        // Owner-enforced agent restraint policy (v2.1 — appended safely after existing fields)
        bool enforceTargetAllowlist;
        bool allowWarnAttestations;
        mapping(address => bool) allowedTargets;
        address[] cappedTokens;
        mapping(address => bool) isCappedToken;
        mapping(address => uint256) perTxSpendCap;
        mapping(address => uint256) dailySpendCap;
        // token => hour index (block.timestamp / 1 hours) => amount spent by session keys in that hour
        mapping(address => mapping(uint256 => uint256)) hourlySpent;
        // Session keys may only grant allowances / operator rights to these spenders
        mapping(address => bool) allowedSpenders;
        // false (default): a session key may only decrease balances of assets that have a spend cap
        bool allowUncappedOutflows;
        // Extra functions (beyond the standard ERC-20 set) a session key may call on a capped / protected token
        mapping(address => mapping(bytes4 => bool)) allowedTokenSelectors;
        // Two-step transfer of the explicit `owner` key (standalone mode / optional extra owner in EIP-7702 mode)
        address pendingOwner;
    }

    /// @dev Rolling window = current hour + previous 24 full hours, so any 24h span is always covered.
    uint256 private constant ROLLING_BUCKETS = 25;

    // ============================================================
    // EIP-712 & ERC-1271 / Receiver Constants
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

    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;

    /// @dev Account-bound wrapper a separate `owner` key signs for ERC-1271 (prevents cross-account replay).
    bytes32 public constant ACCOUNT_MESSAGE_TYPEHASH = keccak256("TxFirewallAccountMessage(bytes32 hash)");

    // Approval-granting selectors a session key may only use with owner-allowlisted spenders
    bytes4 private constant SEL_APPROVE = 0x095ea7b3; // approve(address,uint256) — ERC-20 and ERC-721
    bytes4 private constant SEL_INCREASE_ALLOWANCE = 0x39509351; // increaseAllowance(address,uint256)
    bytes4 private constant SEL_SET_APPROVAL_FOR_ALL = 0xa22cb465; // setApprovalForAll(address,bool)
    bytes4 private constant SEL_PERMIT2_APPROVE = 0x87517c45; // Permit2 approve(address,address,uint160,uint48)
    bytes4 private constant SEL_AUTHORIZE_OPERATOR = 0x959b8c3f; // ERC-777 authorizeOperator(address)

    // Standard ERC-20 functions a session key may always call on a capped / protected token. Every one of them is
    // already bounded by spend caps, protectedTokens, or the spender allowlist. Anything else is denied by default.
    bytes4 private constant SEL_TRANSFER = 0xa9059cbb; // transfer(address,uint256)
    bytes4 private constant SEL_TRANSFER_FROM = 0x23b872dd; // transferFrom(address,address,uint256)
    bytes4 private constant SEL_DECREASE_ALLOWANCE = 0xa457c2d7; // decreaseAllowance(address,uint256)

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
    // ERC-1271 + ERC-721 / ERC-1155 Receivers + ERC-165
    // ============================================================

    /// @notice Account-bound hash a separate `owner` key must sign for ERC-1271 validation.
    function replaySafeHash(bytes32 hash) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked("\x19\x01", domainSeparator(), keccak256(abi.encode(ACCOUNT_MESSAGE_TYPEHASH, hash)))
        );
    }

    /// @notice ERC-1271 signature validation so EIP-7702 delegated EOAs remain compatible with
    ///         USDC EIP-3009 (transferWithAuthorization / x402 payments), Permit, and Permit2.
    /// @dev Two accepted signers, NEVER a session key:
    ///      - the root EOA key (`address(this)`, EIP-7702 mode) over the raw hash, exactly as before delegation;
    ///      - a separate `owner` key over `replaySafeHash(hash)`. The wrapper binds the signature to this account
    ///        and chain, so one owner signature cannot be replayed on another account with the same owner.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        address rawSigner = _tryRecoverSigner(hash, signature);
        if (rawSigner != address(0) && rawSigner == address(this)) {
            return ERC1271_MAGIC;
        }
        address ownerAddr = _store().owner;
        if (ownerAddr != address(0) && ownerAddr != address(this)) {
            address wrappedSigner = _tryRecoverSigner(replaySafeHash(hash), signature);
            if (wrappedSigner != address(0) && wrappedSigner == ownerAddr) {
                return ERC1271_MAGIC;
            }
        }
        return ERC1271_INVALID;
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return 0x150b7a02;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return 0xf23a6e61;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return 0xbc197c81;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 // ERC-165
            || interfaceId == 0x1626ba7e // ERC-1271
            || interfaceId == 0x150b7a02 // ERC-721TokenReceiver
            || interfaceId == 0x4e2312e0; // ERC-1155TokenReceiver
    }

    // ============================================================
    // Owner Configuration (Never callable by agent sessionKey!)
    // ============================================================

    /// @notice One-time initializer.
    ///         - In EIP-7702 delegated EOA mode (address(this) != SELF): ONLY address(this) can initialize.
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
            if (initialOwner == address(0)) revert ZeroAddress();
        }
        if (attester == address(0)) revert ZeroAddress();
        s.owner = initialOwner;
        s.trustedAttester = attester;
        // Closed by default: a session key can only call targets the owner allowlisted (setTargetAllowed), unless the
        // owner turns this off with setPolicy(false, ...). Assets the guard cannot measure by balance (ERC-1155,
        // LP / vault positions whose proceeds can be redirected) are then only reachable through chosen contracts.
        s.enforceTargetAllowlist = true;
        emit OwnershipTransferred(address(0), initialOwner);
        emit PolicyUpdated(true, false);
        if (initialSessionKey != address(0)) {
            s.sessionKeys[initialSessionKey] = true;
            emit SessionKeyUpdated(initialSessionKey, true);
        }
        emit AttesterUpdated(attester, false);
    }

    /// @notice Starts a two-step transfer of the explicit `owner` key; the new owner must call acceptOwnership().
    ///         (In EIP-7702 mode the root EOA key is always an owner as well and can do this at any time.)
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        GuardStorage storage s = _store();
        s.pendingOwner = newOwner;
        emit OwnershipTransferStarted(s.owner, newOwner);
    }

    function acceptOwnership() external {
        GuardStorage storage s = _store();
        if (msg.sender != s.pendingOwner) revert Unauthorized();
        emit OwnershipTransferred(s.owner, msg.sender);
        s.owner = msg.sender;
        s.pendingOwner = address(0);
    }

    function pendingOwner() external view returns (address) {
        return _store().pendingOwner;
    }

    function setTrustedAttester(address attester, bool requireForOwner) external onlyOwner {
        if (attester == address(0)) revert ZeroAddress();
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

    /// @notice Owner-controlled restraint policy for session keys.
    /// @param enforceAllowlist If true, sessionKey can ONLY call targets explicitly allowlisted via setTargetAllowed.
    /// @param allowWarn If false (default), off-chain TxFirewall attester refuses to sign WARN verdicts for this account.
    function setPolicy(bool enforceAllowlist, bool allowWarn) external onlyOwner {
        GuardStorage storage s = _store();
        s.enforceTargetAllowlist = enforceAllowlist;
        s.allowWarnAttestations = allowWarn;
        emit PolicyUpdated(enforceAllowlist, allowWarn);
    }

    function setTargetAllowed(address target, bool allowed) external onlyOwner {
        _store().allowedTargets[target] = allowed;
        emit TargetAllowlistUpdated(target, allowed);
    }

    function setTargetsAllowed(address[] calldata targets, bool allowed) external onlyOwner {
        GuardStorage storage s = _store();
        for (uint256 i = 0; i < targets.length; i++) {
            s.allowedTargets[targets[i]] = allowed;
            emit TargetAllowlistUpdated(targets[i], allowed);
        }
    }

    /// @notice Configures per-transaction and rolling 24h outflow spend caps enforced on-chain for session keys.
    ///         Unless `allowUncappedOutflows` is set, a session key can ONLY decrease balances of assets capped here.
    /// @param token address(0) for native ETH, or an ERC-20 token address.
    /// @param perTxCap Maximum net balance decrease allowed in a single tx (0 = no per-tx limit).
    /// @param dailyCap Maximum cumulative net balance decrease in any rolling 24h span (0 = no daily limit).
    ///        Setting both to 0 removes the cap, which makes the asset un-spendable by session keys by default.
    function setSpendCap(address token, uint256 perTxCap, uint256 dailyCap) external onlyOwner {
        GuardStorage storage s = _store();
        s.perTxSpendCap[token] = perTxCap;
        s.dailySpendCap[token] = dailyCap;
        if ((perTxCap > 0 || dailyCap > 0) && !s.isCappedToken[token]) {
            s.isCappedToken[token] = true;
            s.cappedTokens.push(token);
        }
        emit SpendCapUpdated(token, perTxCap, dailyCap);
    }

    /// @notice Allowlists a spender / operator that session keys may grant allowances to (routers, Permit2, ...).
    ///         Session keys can never approve a spender that is not on this list; revocations are always allowed.
    function setSpenderAllowed(address spender, bool allowed) external onlyOwner {
        _store().allowedSpenders[spender] = allowed;
        emit SpenderAllowlistUpdated(spender, allowed);
    }

    function setSpendersAllowed(address[] calldata spenders, bool allowed) external onlyOwner {
        GuardStorage storage s = _store();
        for (uint256 i = 0; i < spenders.length; i++) {
            s.allowedSpenders[spenders[i]] = allowed;
            emit SpenderAllowlistUpdated(spenders[i], allowed);
        }
    }

    /// @notice Lets session keys call one extra function on a capped / protected token (e.g. WETH `deposit()`
    ///         0xd0e30db0 or `withdraw(uint256)` 0x2e1a7d4d). Use selector 0x00000000 to allow empty calldata
    ///         (a plain ETH send to the token contract). Standard ERC-20 functions never need this.
    function setTokenFunctionAllowed(address token, bytes4 selector, bool allowed) external onlyOwner {
        _store().allowedTokenSelectors[token][selector] = allowed;
        emit TokenFunctionAllowlistUpdated(token, selector, allowed);
    }

    /// @notice Explicit owner opt-out of the default-closed rule that session keys may only spend capped assets.
    ///         Leave false unless the agent must be able to move arbitrary tokens without limits.
    function setAllowUncappedOutflows(bool allowed) external onlyOwner {
        _store().allowUncappedOutflows = allowed;
        emit UncappedOutflowsUpdated(allowed);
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

    function allowWarnAttestations() external view returns (bool) {
        return _store().allowWarnAttestations;
    }

    function enforceTargetAllowlist() external view returns (bool) {
        return _store().enforceTargetAllowlist;
    }

    function isTargetAllowed(address target) external view returns (bool) {
        return _store().allowedTargets[target];
    }

    function isSpenderAllowed(address spender) external view returns (bool) {
        return _store().allowedSpenders[spender];
    }

    function allowUncappedOutflows() external view returns (bool) {
        return _store().allowUncappedOutflows;
    }

    /// @notice True when `token` is under owner policy (has a spend cap or is a protected token).
    function isPolicyToken(address token) external view returns (bool) {
        return _isPolicyToken(_store(), token);
    }

    /// @notice Whether a session key may call `selector` on `target`. Always true for targets that are not
    ///         policy tokens; for policy tokens only standard ERC-20 functions and owner-allowlisted selectors.
    function isTokenCallAllowed(address target, bytes4 selector) external view returns (bool) {
        GuardStorage storage s = _store();
        return !_isPolicyToken(s, target) || _isStandardErc20Selector(selector) || s.allowedTokenSelectors[target][selector];
    }

    /// @return perTxCap per-transaction cap (0 = none)
    /// @return dailyCap rolling-24h cap (0 = none)
    /// @return spentRolling24h amount session keys spent in the current rolling window
    function getSpendCap(address token)
        external
        view
        returns (uint256 perTxCap, uint256 dailyCap, uint256 spentRolling24h)
    {
        GuardStorage storage s = _store();
        return (s.perTxSpendCap[token], s.dailySpendCap[token], _rollingSpent(s, token));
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

        // Session key restraints enforced on-chain regardless of off-chain attestation:
        if (!callerIsOwner) {
            if (target == address(this)) revert SelfCallForbidden();
            if (s.enforceTargetAllowlist && !s.allowedTargets[target]) {
                revert TargetNotAllowed(target);
            }
        }

        // Enforce deadline, maxBlock, sequential nonce, and fresh EIP-712 TxFirewall attestation
        _checkFreshness(pc.deadline, pc.maxBlock);
        if (s.trustedAttester == address(0)) revert AttesterNotConfigured();
        if (pc.nonce != s.nonce) revert InvalidNonce(s.nonce, pc.nonce);
        s.nonce = pc.nonce + 1;

        bytes32 digest = computeAttestationDigest(target, value, data, pc);
        if (_recoverSigner(digest, attesterSig) != s.trustedAttester) {
            revert InvalidSignature();
        }

        result = _executeAndAssert(target, value, data, pc, s, callerIsOwner);
        emit GuardedExecution(msg.sender, target, value, pc.nonce, true);
    }

    /// @notice Permissionless self-enforced post-condition execution for owner / self-delegated EIP-7702 EOAs
    ///         when requireAttestationForOwner is false.
    function executeWithPostConditions(
        address target,
        uint256 value,
        bytes calldata data,
        PostConditions calldata pc
    ) external payable nonReentrant onlyOwner returns (bytes memory result) {
        GuardStorage storage s = _store();
        if (s.requireAttestationForOwner) revert Unauthorized();
        _checkFreshness(pc.deadline, pc.maxBlock);

        result = _executeAndAssert(target, value, data, pc, s, true);
        emit GuardedExecution(msg.sender, target, value, pc.nonce, false);
    }

    // ============================================================
    // Internal Snapshot, Execution & Atomic Post-Condition + Policy Engine
    // ============================================================

    function _checkFreshness(uint64 deadline, uint64 maxBlock) private view {
        if (deadline != 0 && block.timestamp > deadline) {
            revert DeadlineExpired(deadline, block.timestamp);
        }
        if (maxBlock != 0 && block.number > maxBlock) {
            revert MaxBlockExceeded(maxBlock, block.number);
        }
    }

    struct ExecSnapshot {
        uint256[] preBalances;
        uint256[] preProtected;
        bool[] protectedSkip;
        uint256[] preCapped;
        uint256 preNative;
        uint256 preDirectTarget;
        address revokedSpender;
        bool trackDirectTarget;
    }

    function _executeAndAssert(
        address target,
        uint256 value,
        bytes calldata data,
        PostConditions calldata pc,
        GuardStorage storage s,
        bool callerIsOwner
    ) private returns (bytes memory result) {
        // Session keys: only known functions on policy tokens, and allowances only to owner-allowlisted spenders
        ExecSnapshot memory snap;
        if (!callerIsOwner) {
            _enforcePolicyTokenFunction(s, target, data);
            snap.revokedSpender = _enforceApprovalSpender(s, target, data);
            (snap.trackDirectTarget, snap.preDirectTarget) = _snapshotDirectTarget(s, target, data);
            snap.preCapped = _snapshotCapped(s);
        }
        snap.preNative = address(this).balance;
        snap.preBalances = _snapshotBalances(pc.balances);
        (snap.preProtected, snap.protectedSkip) = _snapshotProtected(s, pc.balances, callerIsOwner);

        bool ok;
        (ok, result) = target.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(result, 0x20), mload(result))
            }
        }

        _enforceBalances(pc.balances, snap.preBalances);
        _enforceProtected(s, snap.preProtected, snap.protectedSkip);
        if (!callerIsOwner) {
            if (!s.allowUncappedOutflows) {
                _enforceNoUncappedOutflow(s, pc.balances, target, snap);
            }
            if (snap.preCapped.length > 0) _enforceSpendCaps(s, snap.preCapped);
            // A zero-amount `approve` to a non-allowlisted spender must really leave a zero ERC-20 allowance.
            // (On an ERC-721, approve(spender, 0) would approve token #0; the allowance read fails there and reverts.)
            if (snap.revokedSpender != address(0) && _readAllowance(target, snap.revokedSpender) != 0) {
                revert RevocationNotEffective(target, snap.revokedSpender);
            }
        }
        _enforceApprovals(pc);
    }

    /// @dev Inspects session-key calldata for allowance / operator grants. Reverts on any non-zero grant for a
    ///      protected token (even to an allowlisted spender) and on any non-zero grant to a non-allowlisted spender.
    ///      Returns the spender of a zero-amount `approve` to a non-allowlisted spender so the caller can verify
    ///      after execution that it really was an ERC-20 revocation.
    function _enforceApprovalSpender(GuardStorage storage s, address target, bytes calldata data)
        private
        view
        returns (address)
    {
        if (data.length < 4) return address(0);
        bytes4 sel = bytes4(data[0:4]);

        if (sel == SEL_APPROVE || sel == SEL_INCREASE_ALLOWANCE || sel == SEL_SET_APPROVAL_FOR_ALL) {
            if (data.length < 68) revert MalformedApprovalCall();
            address spender = address(uint160(uint256(bytes32(data[4:36]))));
            uint256 amountOrFlag = uint256(bytes32(data[36:68]));
            if (amountOrFlag != 0) {
                if (!s.allowedSpenders[spender]) revert SpenderNotAllowed(spender);
                if (_isProtectedToken(s, target)) revert ProtectedTokenApprovalForbidden(target, spender);
                return address(0);
            }
            if (s.allowedSpenders[spender]) return address(0);
            // Zero amount / `false`: a revocation. Only `approve` is ambiguous (ERC-721 token #0), so verify it later.
            return sel == SEL_APPROVE ? spender : address(0);
        }
        if (sel == SEL_PERMIT2_APPROVE) {
            if (data.length < 132) revert MalformedApprovalCall();
            address token = address(uint160(uint256(bytes32(data[4:36]))));
            address spender = address(uint160(uint256(bytes32(data[36:68]))));
            uint256 amount = uint256(bytes32(data[68:100]));
            if (amount != 0) {
                if (!s.allowedSpenders[spender]) revert SpenderNotAllowed(spender);
                if (_isProtectedToken(s, token)) revert ProtectedTokenApprovalForbidden(token, spender);
            }
            return address(0);
        }
        if (sel == SEL_AUTHORIZE_OPERATOR) {
            if (data.length < 36) revert MalformedApprovalCall();
            address operator = address(uint160(uint256(bytes32(data[4:36]))));
            if (!s.allowedSpenders[operator]) revert SpenderNotAllowed(operator);
            if (_isProtectedToken(s, target)) revert ProtectedTokenApprovalForbidden(target, operator);
        }
        return address(0);
    }

    function _hasCap(GuardStorage storage s, address token) private view returns (bool) {
        return s.perTxSpendCap[token] > 0 || s.dailySpendCap[token] > 0;
    }

    function _isProtectedToken(GuardStorage storage s, address token) private view returns (bool) {
        uint256 pLen = s.protectedTokens.length;
        for (uint256 i = 0; i < pLen; i++) {
            if (s.protectedTokens[i] == token) return true;
        }
        return false;
    }

    /// @dev A token under owner policy: it has (or once had) a spend cap, or it is a protected token. Removing a
    ///      cap makes the token unspendable for session keys; it must not also re-open non-standard functions on it.
    function _isPolicyToken(GuardStorage storage s, address token) private view returns (bool) {
        return s.isCappedToken[token] || _isProtectedToken(s, token);
    }

    function _isStandardErc20Selector(bytes4 sel) private pure returns (bool) {
        return sel == SEL_TRANSFER || sel == SEL_TRANSFER_FROM || sel == SEL_APPROVE
            || sel == SEL_INCREASE_ALLOWANCE || sel == SEL_DECREASE_ALLOWANCE;
    }

    /// @dev Default-deny for session-key calls made directly to a capped / protected token: only the standard
    ///      ERC-20 functions (each already bounded by caps, protectedTokens or the spender allowlist) and selectors
    ///      the owner allowlisted. Closes non-standard approval / operator / admin functions on policy tokens.
    function _enforcePolicyTokenFunction(GuardStorage storage s, address target, bytes calldata data) private view {
        if (!_isPolicyToken(s, target)) return;
        bytes4 sel = data.length >= 4 ? bytes4(data[0:4]) : bytes4(0);
        if (data.length >= 4 && _isStandardErc20Selector(sel)) return;
        if (s.allowedTokenSelectors[target][sel]) return;
        revert TokenFunctionNotAllowed(target, sel);
    }

    /// @dev Snapshots `target`'s balance on direct transfer / transferFrom calls to an uncapped token so even a
    ///      compromised attester omitting `target` from `pc.balances` cannot drain it when uncapped outflows are closed.
    function _snapshotDirectTarget(GuardStorage storage s, address target, bytes calldata data)
        private
        view
        returns (bool track, uint256 preBal)
    {
        if (s.allowUncappedOutflows || data.length < 4 || target == address(0) || _hasCap(s, target)) {
            return (false, 0);
        }
        bytes4 sel = bytes4(data[0:4]);
        if (sel != SEL_TRANSFER && sel != SEL_TRANSFER_FROM) return (false, 0);
        return (true, _readBalance(target));
    }

    /// @dev Default-closed outflow rule for session keys: any asset whose balance dropped must have a spend cap.
    ///      Covers native ETH, every token named in the attested balance rules, and direct transfer/transferFrom targets.
    function _enforceNoUncappedOutflow(
        GuardStorage storage s,
        BalanceRule[] calldata rules,
        address target,
        ExecSnapshot memory snap
    ) private view {
        uint256 postNative = address(this).balance;
        if (postNative < snap.preNative && !_hasCap(s, address(0))) {
            revert UncappedOutflow(address(0), snap.preNative - postNative);
        }
        if (snap.trackDirectTarget) {
            uint256 postDirect = _readBalance(target);
            if (postDirect < snap.preDirectTarget) {
                revert UncappedOutflow(target, snap.preDirectTarget - postDirect);
            }
        }
        uint256 len = rules.length;
        for (uint256 i = 0; i < len; i++) {
            address tok = rules[i].token;
            if (tok == address(0)) continue;
            uint256 postBal = _readBalance(tok);
            if (postBal < snap.preBalances[i] && !_hasCap(s, tok)) {
                revert UncappedOutflow(tok, snap.preBalances[i] - postBal);
            }
        }
    }

    function _rollingSpent(GuardStorage storage s, address token) private view returns (uint256 total) {
        uint256 hourNow = block.timestamp / 1 hours;
        mapping(uint256 => uint256) storage buckets = s.hourlySpent[token];
        for (uint256 i = 0; i < ROLLING_BUCKETS; i++) {
            if (hourNow < i) break;
            total += buckets[hourNow - i];
        }
    }

    function _snapshotBalances(BalanceRule[] calldata rules) private view returns (uint256[] memory pre) {
        uint256 len = rules.length;
        pre = new uint256[](len);
        for (uint256 i = 0; i < len; i++) {
            pre[i] = _readBalance(rules[i].token);
        }
    }

    function _enforceBalances(BalanceRule[] calldata rules, uint256[] memory pre) private view {
        uint256 len = rules.length;
        for (uint256 i = 0; i < len; i++) {
            uint256 postBal = _readBalance(rules[i].token);
            int256 delta = _signedDelta(postBal, pre[i]);
            if (delta < rules[i].minDelta) {
                revert BalancePostConditionFailed(rules[i].token, delta, rules[i].minDelta);
            }
        }
    }

    function _snapshotProtected(GuardStorage storage s, BalanceRule[] calldata rules, bool callerIsOwner)
        private
        view
        returns (uint256[] memory pre, bool[] memory skip)
    {
        uint256 pLen = s.protectedTokens.length;
        pre = new uint256[](pLen);
        skip = new bool[](pLen);
        uint256 bLen = rules.length;
        for (uint256 i = 0; i < pLen; i++) {
            address pTok = s.protectedTokens[i];
            if (callerIsOwner) {
                for (uint256 j = 0; j < bLen; j++) {
                    if (rules[j].token == pTok) {
                        skip[i] = true;
                        break;
                    }
                }
            }
            if (!skip[i]) pre[i] = _readBalance(pTok);
        }
    }

    function _enforceProtected(GuardStorage storage s, uint256[] memory pre, bool[] memory skip) private view {
        uint256 pLen = pre.length;
        for (uint256 i = 0; i < pLen; i++) {
            if (!skip[i]) {
                address pTok = s.protectedTokens[i];
                uint256 postBal = _readBalance(pTok);
                if (postBal < pre[i]) {
                    revert ProtectedTokenDrained(pTok, pre[i], postBal);
                }
            }
        }
    }

    function _snapshotCapped(GuardStorage storage s) private view returns (uint256[] memory pre) {
        uint256 cLen = s.cappedTokens.length;
        pre = new uint256[](cLen);
        for (uint256 i = 0; i < cLen; i++) {
            address cTok = s.cappedTokens[i];
            if (s.perTxSpendCap[cTok] > 0 || s.dailySpendCap[cTok] > 0) {
                pre[i] = _readBalance(cTok);
            }
        }
    }

    function _enforceSpendCaps(GuardStorage storage s, uint256[] memory preCapped) private {
        uint256 cLen = preCapped.length;
        for (uint256 i = 0; i < cLen; i++) {
            address cTok = s.cappedTokens[i];
            uint256 perTxCap = s.perTxSpendCap[cTok];
            uint256 dailyCap = s.dailySpendCap[cTok];
            if (perTxCap == 0 && dailyCap == 0) continue;

            uint256 postBal = _readBalance(cTok);
            if (postBal < preCapped[i]) {
                uint256 outflow = preCapped[i] - postBal;
                if (perTxCap > 0 && outflow > perTxCap) {
                    revert PerTxSpendCapExceeded(cTok, outflow, perTxCap);
                }
                if (dailyCap > 0) {
                    uint256 projected = _rollingSpent(s, cTok) + outflow;
                    if (projected > dailyCap) {
                        revert DailySpendCapExceeded(cTok, projected, dailyCap);
                    }
                }
                // Always record, so a daily cap added later still sees recent spending
                s.hourlySpent[cTok][block.timestamp / 1 hours] += outflow;
            }
        }
    }

    function _enforceApprovals(PostConditions calldata pc) private view {
        uint256 aLen = pc.approvals.length;
        for (uint256 i = 0; i < aLen; i++) {
            ApprovalRule calldata rule = pc.approvals[i];
            uint256 actual = _readAllowance(rule.token, rule.spender);
            if (actual > rule.maxAllowance) {
                revert ApprovalPostConditionFailed(rule.token, rule.spender, actual, rule.maxAllowance);
            }
        }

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

    function _tryRecoverSigner(bytes32 digest, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return address(0);
        if (uint256(s) > SECP256K1_HALF_N) return address(0);
        return ecrecover(digest, v, r, s);
    }

    function _recoverSigner(bytes32 digest, bytes calldata sig) private pure returns (address) {
        address signer = _tryRecoverSigner(digest, sig);
        if (signer == address(0)) revert InvalidSignature();
        return signer;
    }
}
