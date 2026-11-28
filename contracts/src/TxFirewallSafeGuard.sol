// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title TxFirewallSafeGuard
/// @notice Hardened Safe (Gnosis Safe v1.3/v1.4) Guard module that:
///         1. Refuses any Safe transaction lacking a fresh TxFirewall EIP-712 attestation
///         2. Blocks Safe self-calls (setGuard, enableModule, addOwner, setFallbackHandler) and guard calls
///            unless explicitly pre-authorized one-time by the off-Safe guard `owner`
///         3. Blocks delegatecalls AND Safe gas-refund drains (gasPrice / gasToken / refundReceiver must be 0)
///         4. Enforces ALL BalanceRule[] + ApprovalRule[] post-conditions across checkTransaction -> checkAfterExecution
///            using EIP-1153 transient storage — INCLUDING when the inner call reverts (success == false)!
///         5. Enforces owner-set policy on-chain, closed by default:
///            - balances may only decrease for assets that have a spend cap (covers native ETH, attested balance
///              rules, and direct transfer/transferFrom calls; add vault tokens to protectedTokens[] to prevent
///              indirect drains via routers/spenders)
///            - per-tx and rolling-24h spend caps (hourly buckets; any 24h span stays under the cap)
///            - approvals / operator grants only to owner-allowlisted spenders, and never non-zero on protectedTokens
///            - on capped / protected tokens only standard ERC-20 functions (plus owner-allowlisted selectors) may be called
///            - target allowlist, ON by default (assets this guard cannot measure by balance — ERC-1155, LP / vault
///              positions — are only reachable through targets the owner allowlisted)
///            - owner-protected tokens can never decrease or receive non-zero approvals, whatever the attestation says
///         6. Only the Safe, a Safe owner, or the guard owner can arm an attestation, so outsiders cannot burn
///            the attestation nonce or overwrite a pending attestation.
///         7. Safe modules bypass guards by design (Safe v1.3 / v1.4). While the Safe has ANY module enabled this
///            guard refuses every transaction unless the guard owner explicitly accepted that with setAllowModules.
///            Enabling a new module is itself a Safe self-call, which this guard already blocks.
///         8. Reentrancy-locked: Safe.execTransaction is not reentrancy-guarded, so a nested Safe transaction (or a
///            nested armAttestation) while one is being checked would overwrite this guard's snapshots and skip the
///            outer post-conditions. Both entry points revert while a check is in progress.
contract TxFirewallSafeGuard {
    struct BalanceRule {
        address token; // address(0) = native ETH
        int256 minDelta;
    }

    struct ApprovalRule {
        address token;
        address spender;
        uint256 maxAllowance;
    }

    struct SafePostConditions {
        uint64 deadline;
        uint64 maxBlock;
        uint256 nonce;
        BalanceRule[] balances;
        ApprovalRule[] approvals;
    }

    address public immutable safe;
    address public owner;
    /// @notice Two-step ownership: the new owner must accept, so a typo cannot brick guard administration
    address public pendingOwner;
    address public trustedAttester;
    uint256 public attestNonce;

    // Owner-set restraint policy
    bool public enforceTargetAllowlist;
    bool public allowWarnAttestations;
    mapping(address => bool) public allowedTargets;
    address[] public cappedTokens;
    mapping(address => bool) private isCappedToken;
    mapping(address => uint256) public perTxSpendCap;
    mapping(address => uint256) public dailySpendCap;
    // token => hour index (block.timestamp / 1 hours) => amount spent in that hour
    mapping(address => mapping(uint256 => uint256)) public hourlySpent;
    // Safe transactions may only grant allowances / operator rights to these spenders
    mapping(address => bool) public allowedSpenders;
    // false (default): balances may only decrease for assets that have a spend cap
    bool public allowUncappedOutflows;
    // Extra functions (beyond the standard ERC-20 set) that may be called on a capped token
    mapping(address => mapping(bytes4 => bool)) public allowedTokenSelectors;
    // false (default): refuse to operate while the Safe has any module enabled (modules bypass this guard)
    bool public allowModules;
    // Tokens whose Safe balance may NEVER decrease in a guarded transaction, whatever the attestation says
    address[] public protectedTokens;
    mapping(address => bool) public isProtectedToken;

    /// @dev Rolling window = current hour + previous 24 full hours, so any 24h span is always covered.
    uint256 private constant ROLLING_BUCKETS = 25;

    // One-time emergency admin bypass pre-authorized strictly by guard `owner` (e.g. for legitimate setGuard rotation)
    bytes32 public authorizedAdminCallHash;
    /// @notice The pre-authorization above expires at this timestamp (it must not linger indefinitely)
    uint64 public authorizedAdminCallExpiry;
    uint64 public constant ADMIN_CALL_TTL = 1 hours;

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("TxFirewallSafeGuard");
    bytes32 private constant VERSION_HASH = keccak256("1");
    bytes32 public constant SAFE_ATTESTATION_TYPEHASH = keccak256(
        "SafeAttestation(address safe,address to,uint256 value,bytes32 dataHash,uint8 operation,bytes32 postConditionsHash,uint256 nonce,uint64 deadline,uint64 maxBlock)"
    );

    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    uint256 private constant MAX_RULES = 16;
    uint256 private constant MAX_CAPPED_TOKENS = 64;

    // Approval-granting selectors that are only allowed with owner-allowlisted spenders
    bytes4 private constant SEL_APPROVE = 0x095ea7b3; // approve(address,uint256) — ERC-20 and ERC-721
    bytes4 private constant SEL_INCREASE_ALLOWANCE = 0x39509351; // increaseAllowance(address,uint256)
    bytes4 private constant SEL_SET_APPROVAL_FOR_ALL = 0xa22cb465; // setApprovalForAll(address,bool)
    bytes4 private constant SEL_PERMIT2_APPROVE = 0x87517c45; // Permit2 approve(address,address,uint160,uint48)
    bytes4 private constant SEL_AUTHORIZE_OPERATOR = 0x959b8c3f; // ERC-777 authorizeOperator(address)

    // Standard ERC-20 functions that may always be called on a capped token (each is bounded by caps / allowlist)
    bytes4 private constant SEL_TRANSFER = 0xa9059cbb; // transfer(address,uint256)
    bytes4 private constant SEL_TRANSFER_FROM = 0x23b872dd; // transferFrom(address,address,uint256)
    bytes4 private constant SEL_DECREASE_ALLOWANCE = 0xa457c2d7; // decreaseAllowance(address,uint256)

    /// @dev Safe sentinel used as the head of its linked lists
    address private constant SENTINEL = address(0x1);

    // Direct number constants for EIP-1153 transient storage layout (valid in inline assembly)
    uint256 private constant T_ACTIVE = 0x1000;
    uint256 private constant T_BAL_LEN = 0x1001;
    uint256 private constant T_APP_LEN = 0x1002;
    uint256 private constant T_CAP_LEN = 0x1003;
    uint256 private constant T_PRE_NATIVE = 0x1004;
    uint256 private constant T_REVOKE_TOKEN = 0x1005;
    uint256 private constant T_REVOKE_SPENDER = 0x1006;
    uint256 private constant T_PROT_LEN = 0x1007;
    uint256 private constant T_DIRECT_TOK = 0x1008;
    uint256 private constant T_DIRECT_PRE = 0x1009;
    uint256 private constant T_BAL_BASE = 0x2000; // 3 slots per rule: token, preBal, minDelta
    uint256 private constant T_APP_BASE = 0x3000; // 3 slots per rule: token, spender, maxAllowance
    uint256 private constant T_CAP_BASE = 0x4000; // 2 slots per capped token: token, preBal
    uint256 private constant T_PROT_BASE = 0x5000; // 2 slots per protected token: token, preBal

    // T_ACTIVE states
    uint256 private constant IDLE = 0;
    uint256 private constant CHECKING = 1; // between checkTransaction and checkAfterExecution of a guarded tx
    uint256 private constant ADMIN_CALL = 2; // between the hooks of an owner-authorized Safe self-call

    struct ArmedHeader {
        address to;
        uint256 value;
        bytes32 dataHash;
        uint8 operation;
        uint64 deadline;
        uint64 maxBlock;
        bool valid;
    }

    ArmedHeader public armed;
    BalanceRule[] private armedBalances;
    ApprovalRule[] private armedApprovals;

    error Unauthorized();
    error DelegateCallBlocked();
    error SelfOrGuardCallBlocked();
    error GasRefundForbidden();
    error TargetNotAllowed(address target);
    error TooManyRules();
    error MissingOrMismatchedAttestation();
    error AttestationExpired();
    error MaxBlockExceeded(uint64 maxBlock, uint256 currentBlock);
    error InvalidNonce(uint256 expected, uint256 provided);
    error InvalidSignature();
    error BalancePostConditionFailed(address token, int256 actualDelta, int256 minDelta);
    error ApprovalPostConditionFailed(address token, address spender, uint256 actualAllowance, uint256 maxAllowance);
    error UnexpectedDrainOnFailedCall(address token, uint256 preBalance, uint256 postBalance);
    error PerTxSpendCapExceeded(address token, uint256 actualOutflow, uint256 cap);
    error DailySpendCapExceeded(address token, uint256 projectedSpent, uint256 dailyCap);
    error UncappedOutflow(address token, uint256 outflow);
    error SpenderNotAllowed(address spender);
    error MalformedApprovalCall();
    error RevocationNotEffective(address token, address spender);
    error TokenFunctionNotAllowed(address token, bytes4 selector);
    error ModulesEnabledOnSafe();
    error Reentrancy();
    error ZeroAddress();
    error AdminCallAuthorizationExpired();
    error ProtectedTokenDrained(address token, uint256 preBalance, uint256 postBalance);
    error ProtectedTokenApprovalForbidden(address token, address spender);

    event AdminCallAuthorized(bytes32 indexed callHash);
    event SpenderAllowlistUpdated(address indexed spender, bool allowed);
    event UncappedOutflowsUpdated(bool allowed);
    event TokenFunctionAllowlistUpdated(address indexed token, bytes4 indexed selector, bool allowed);
    event ModulesAllowedUpdated(bool allowed);
    event AdminCallCancelled(bytes32 indexed callHash);
    event AttesterUpdated(address indexed attester);
    event PolicyUpdated(bool enforceTargetAllowlist, bool allowWarnAttestations);
    event TargetAllowlistUpdated(address indexed target, bool allowed);
    event SpendCapUpdated(address indexed token, uint256 perTxCap, uint256 dailyCap);
    event ProtectedTokensUpdated(uint256 count);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    constructor(address _safe, address _owner, address _trustedAttester) {
        if (_safe == address(0) || _owner == address(0) || _trustedAttester == address(0)) revert ZeroAddress();
        safe = _safe;
        owner = _owner;
        trustedAttester = _trustedAttester;
        // Closed by default: the Safe can only call targets the owner allowlisted (setTargetAllowed), unless the
        // owner turns this off with setPolicy(false, ...). Balances this guard cannot measure (ERC-1155, LP / vault
        // positions) are therefore only reachable through contracts the owner chose.
        enforceTargetAllowlist = true;
        emit OwnershipTransferred(address(0), _owner);
        emit AttesterUpdated(_trustedAttester);
        emit PolicyUpdated(true, false);
    }

    /// @notice ERC-165 support for Safe Guard interfaceId (0xe6d7a83a)
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0xe6d7a83a || interfaceId == 0x01ffc9a7;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this))
        );
    }

    function hashPostConditions(SafePostConditions calldata pc) public pure returns (bytes32) {
        return keccak256(abi.encode(pc));
    }

    function computeSafeAttestationDigest(
        address to,
        uint256 value,
        bytes32 dataHash,
        uint8 operation,
        SafePostConditions calldata pc
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                SAFE_ATTESTATION_TYPEHASH,
                safe,
                to,
                value,
                dataHash,
                operation,
                hashPostConditions(pc),
                pc.nonce,
                pc.deadline,
                pc.maxBlock
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    // ============================================================
    // Owner Configuration (Off-Safe Cold Owner)
    // ============================================================

    /// @notice Starts a two-step ownership transfer; `newOwner` must call acceptOwnership().
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert Unauthorized();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        pendingOwner = address(0);
    }

    function setTrustedAttester(address newAttester) external onlyOwner {
        if (newAttester == address(0)) revert ZeroAddress();
        trustedAttester = newAttester;
        emit AttesterUpdated(newAttester);
    }

    function setPolicy(bool _enforceAllowlist, bool _allowWarn) external onlyOwner {
        enforceTargetAllowlist = _enforceAllowlist;
        allowWarnAttestations = _allowWarn;
        emit PolicyUpdated(_enforceAllowlist, _allowWarn);
    }

    function setTargetAllowed(address target, bool allowed) external onlyOwner {
        allowedTargets[target] = allowed;
        emit TargetAllowlistUpdated(target, allowed);
    }

    function setTargetsAllowed(address[] calldata targets, bool allowed) external onlyOwner {
        for (uint256 i = 0; i < targets.length; i++) {
            allowedTargets[targets[i]] = allowed;
            emit TargetAllowlistUpdated(targets[i], allowed);
        }
    }

    /// @notice Sets per-tx and rolling-24h caps. Once a token has been capped it stays a "policy token" (standard
    ///         ERC-20 functions only) even if the cap is later set back to zero; with no cap it is simply unspendable.
    function setSpendCap(address token, uint256 perTxCap, uint256 dailyCap) external onlyOwner {
        perTxSpendCap[token] = perTxCap;
        dailySpendCap[token] = dailyCap;
        if ((perTxCap > 0 || dailyCap > 0) && !isCappedToken[token]) {
            if (cappedTokens.length >= MAX_CAPPED_TOKENS) revert TooManyRules();
            isCappedToken[token] = true;
            cappedTokens.push(token);
        }
        emit SpendCapUpdated(token, perTxCap, dailyCap);
    }

    /// @notice Tokens whose Safe balance may never decrease in a guarded transaction (replaces the previous list).
    function setProtectedTokens(address[] calldata tokens) external onlyOwner {
        if (tokens.length > MAX_RULES) revert TooManyRules();
        for (uint256 i = 0; i < protectedTokens.length; i++) {
            isProtectedToken[protectedTokens[i]] = false;
        }
        delete protectedTokens;
        for (uint256 i = 0; i < tokens.length; i++) {
            protectedTokens.push(tokens[i]);
            isProtectedToken[tokens[i]] = true;
        }
        emit ProtectedTokensUpdated(tokens.length);
    }

    function getProtectedTokens() external view returns (address[] memory) {
        return protectedTokens;
    }

    /// @notice Allowlists a spender / operator the Safe may grant allowances to (routers, Permit2, ...).
    ///         Revocations are always allowed.
    function setSpenderAllowed(address spender, bool allowed) external onlyOwner {
        allowedSpenders[spender] = allowed;
        emit SpenderAllowlistUpdated(spender, allowed);
    }

    /// @notice Explicit opt-out of the default-closed rule that balances may only decrease for capped assets.
    function setAllowUncappedOutflows(bool allowed) external onlyOwner {
        allowUncappedOutflows = allowed;
        emit UncappedOutflowsUpdated(allowed);
    }

    function isSpenderAllowed(address spender) external view returns (bool) {
        return allowedSpenders[spender];
    }

    /// @notice Allows one extra function on a capped token (e.g. WETH `deposit()` 0xd0e30db0). Selector 0x00000000
    ///         allows empty calldata (a plain ETH send to the token contract).
    function setTokenFunctionAllowed(address token, bytes4 selector, bool allowed) external onlyOwner {
        allowedTokenSelectors[token][selector] = allowed;
        emit TokenFunctionAllowlistUpdated(token, selector, allowed);
    }

    /// @notice Explicitly accept that the Safe has modules enabled. Modules execute WITHOUT consulting this guard,
    ///         so every enabled module can move funds outside all of the limits above. Leave false unless each
    ///         enabled module is itself trusted.
    function setAllowModules(bool allowed) external onlyOwner {
        allowModules = allowed;
        emit ModulesAllowedUpdated(allowed);
    }

    /// @notice A token under owner policy: it has (or once had) a spend cap, or it is a protected token.
    function isPolicyToken(address token) public view returns (bool) {
        return isCappedToken[token] || isProtectedToken[token];
    }

    /// @notice Whether `selector` may be called on `target` through the Safe. Always true for non-policy targets.
    function isTokenCallAllowed(address target, bytes4 selector) external view returns (bool) {
        return !isPolicyToken(target) || _isStandardErc20Selector(selector) || allowedTokenSelectors[target][selector];
    }

    /// @notice True when the Safe currently has at least one module enabled (or its module list cannot be read).
    function safeHasModules() public view returns (bool) {
        // Safe.getModulesPaginated(address start, uint256 pageSize) — 0xcc2f8452
        (bool ok, bytes memory ret) = safe.staticcall(abi.encodeWithSelector(0xcc2f8452, SENTINEL, uint256(1)));
        if (!ok || ret.length < 96) return true; // fail closed: an unreadable module list is treated as "has modules"
        (address[] memory mods,) = abi.decode(ret, (address[], address));
        return mods.length > 0;
    }

    /// @return perTxCap per-transaction cap (0 = none)
    /// @return dailyCap rolling-24h cap (0 = none)
    /// @return spentRolling24h amount spent in the current rolling window
    function getSpendCap(address token)
        external
        view
        returns (uint256 perTxCap, uint256 dailyCap, uint256 spentRolling24h)
    {
        return (perTxSpendCap[token], dailySpendCap[token], _rollingSpent(token));
    }

    /// @notice Pre-authorizes ONE Safe self-call or guard-call (e.g., setGuard rotation) strictly by guard `owner`.
    ///         The authorization is single-use and expires after ADMIN_CALL_TTL.
    function authorizeOwnerAdminCall(address to, uint256 value, bytes32 dataHash, uint8 operation) external onlyOwner {
        bytes32 h = keccak256(abi.encode(to, value, dataHash, operation));
        authorizedAdminCallHash = h;
        authorizedAdminCallExpiry = uint64(block.timestamp) + ADMIN_CALL_TTL;
        emit AdminCallAuthorized(h);
    }

    /// @notice Withdraws a pending admin-call authorization.
    function cancelAdminCall() external onlyOwner {
        emit AdminCallCancelled(authorizedAdminCallHash);
        authorizedAdminCallHash = bytes32(0);
        authorizedAdminCallExpiry = 0;
    }

    // ============================================================
    // Attestation Arming & Safe Guard Hooks
    // ============================================================

    function armAttestation(
        address to,
        uint256 value,
        bytes32 dataHash,
        uint8 operation,
        SafePostConditions calldata pc,
        bytes calldata sig
    ) external {
        // Only the Safe itself, one of its owners, or the guard owner may arm. Otherwise anyone holding a valid
        // attestation for this Safe could burn the nonce or overwrite a pending attestation (griefing).
        if (msg.sender != safe && msg.sender != owner && !_isSafeOwner(msg.sender)) revert Unauthorized();
        // Never while a Safe transaction is being checked: arming here would feed a nested execTransaction
        _requireIdle();
        if (operation != 0) revert DelegateCallBlocked();
        if (to == safe || to == address(this)) revert SelfOrGuardCallBlocked();
        if (pc.balances.length > MAX_RULES || pc.approvals.length > MAX_RULES) revert TooManyRules();
        if (pc.deadline != 0 && block.timestamp > pc.deadline) revert AttestationExpired();
        if (pc.maxBlock != 0 && block.number > pc.maxBlock) revert MaxBlockExceeded(pc.maxBlock, block.number);
        if (pc.nonce != attestNonce) revert InvalidNonce(attestNonce, pc.nonce);
        attestNonce = pc.nonce + 1;

        bytes32 digest = computeSafeAttestationDigest(to, value, dataHash, operation, pc);
        if (_recover(digest, sig) != trustedAttester) revert InvalidSignature();

        armed = ArmedHeader({
            to: to,
            value: value,
            dataHash: dataHash,
            operation: operation,
            deadline: pc.deadline,
            maxBlock: pc.maxBlock,
            valid: true
        });

        delete armedBalances;
        for (uint256 i = 0; i < pc.balances.length; i++) {
            armedBalances.push(pc.balances[i]);
        }

        delete armedApprovals;
        for (uint256 i = 0; i < pc.approvals.length; i++) {
            armedApprovals.push(pc.approvals[i]);
        }
    }

    /// @notice Called automatically by Safe BEFORE executing any transaction.
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        uint8 operation,
        uint256, /* safeTxGas */
        uint256, /* baseGas */
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory, /* signatures */
        address /* msgSender */
    ) external {
        if (msg.sender != safe) revert Unauthorized();
        // Safe.execTransaction is not reentrancy-guarded. A nested Safe transaction would overwrite the snapshots of
        // the outer one and clear its state, so the outer post-conditions would be skipped. Refuse outright.
        _requireIdle();
        if (operation != 0) revert DelegateCallBlocked();

        // Block Safe gas-refund drain vector (Safe's handlePayment can drain ETH/ERC-20 even on inner call revert!)
        if (gasPrice != 0 || gasToken != address(0) || refundReceiver != address(0)) {
            revert GasRefundForbidden();
        }

        bytes32 dataHash = keccak256(data);

        // Block Safe self-administration (setGuard(0), enableModule, addOwner) and guard calls
        // unless explicitly pre-authorized one-time by off-Safe guard `owner`
        if (to == safe || to == address(this)) {
            bytes32 callHash = keccak256(abi.encode(to, value, dataHash, operation));
            if (authorizedAdminCallHash == bytes32(0) || authorizedAdminCallHash != callHash) {
                revert SelfOrGuardCallBlocked();
            }
            if (block.timestamp > authorizedAdminCallExpiry) revert AdminCallAuthorizationExpired();
            authorizedAdminCallHash = bytes32(0);
            authorizedAdminCallExpiry = 0;
            assembly {
                tstore(T_ACTIVE, ADMIN_CALL)
            }
            return;
        }

        if (enforceTargetAllowlist && !allowedTargets[to]) {
            revert TargetNotAllowed(to);
        }

        // Modules run without consulting this guard; refuse to operate alongside them unless the owner accepted it
        if (!allowModules && safeHasModules()) revert ModulesEnabledOnSafe();

        // Only known functions may be called on a capped token
        _enforcePolicyTokenFunction(to, data);

        _requireArmed(to, value, dataHash, operation);

        // Allowance / operator grants are only allowed to owner-allowlisted spenders and never non-zero on protected tokens
        address revokedSpender = _enforceApprovalSpender(to, data);

        _snapshotRules();
        _beginCheck(to, data, revokedSpender);
    }

    function _beginCheck(address to, bytes memory data, address revokedSpender) private {
        uint256 preNative = safe.balance;
        (address directTok, uint256 directPre) = _snapshotDirectTarget(to, data);
        assembly {
            tstore(T_ACTIVE, CHECKING)
            tstore(T_PRE_NATIVE, preNative)
            tstore(T_REVOKE_TOKEN, to)
            tstore(T_REVOKE_SPENDER, revokedSpender)
            tstore(T_DIRECT_TOK, directTok)
            tstore(T_DIRECT_PRE, directPre)
        }
    }

    function _requireArmed(address to, uint256 value, bytes32 dataHash, uint8 operation) private view {
        ArmedHeader memory a = armed;
        if (!a.valid || a.to != to || a.value != value || a.dataHash != dataHash || a.operation != operation) {
            revert MissingOrMismatchedAttestation();
        }
        if (a.deadline != 0 && block.timestamp > a.deadline) revert AttestationExpired();
        if (a.maxBlock != 0 && block.number > a.maxBlock) revert MaxBlockExceeded(a.maxBlock, block.number);
    }

    /// @dev Copies the armed rules + capped-token balances into EIP-1153 transient storage and consumes the attestation.
    function _snapshotRules() private {
        uint256 bLen = armedBalances.length;
        for (uint256 i = 0; i < bLen; i++) {
            address tok = armedBalances[i].token;
            int256 minDelta = armedBalances[i].minDelta;
            uint256 preBal = _bal(tok, safe);
            uint256 base = T_BAL_BASE + i * 3;
            assembly {
                tstore(base, tok)
                tstore(add(base, 1), preBal)
                tstore(add(base, 2), minDelta)
            }
        }

        uint256 aLen = armedApprovals.length;
        for (uint256 i = 0; i < aLen; i++) {
            address tok = armedApprovals[i].token;
            address spender = armedApprovals[i].spender;
            uint256 maxAllow = armedApprovals[i].maxAllowance;
            uint256 base = T_APP_BASE + i * 3;
            assembly {
                tstore(base, tok)
                tstore(add(base, 1), spender)
                tstore(add(base, 2), maxAllow)
            }
        }

        uint256 cLen = cappedTokens.length;
        for (uint256 i = 0; i < cLen; i++) {
            address cTok = cappedTokens[i];
            // Tokens whose cap was removed are skipped at enforcement time; avoid reading them at all
            uint256 preBal = _hasCap(cTok) ? _bal(cTok, safe) : 0;
            uint256 base = T_CAP_BASE + i * 2;
            assembly {
                tstore(base, cTok)
                tstore(add(base, 1), preBal)
            }
        }

        uint256 pLen = protectedTokens.length;
        for (uint256 i = 0; i < pLen; i++) {
            address pTok = protectedTokens[i];
            uint256 preBal = _bal(pTok, safe);
            uint256 base = T_PROT_BASE + i * 2;
            assembly {
                tstore(base, pTok)
                tstore(add(base, 1), preBal)
            }
        }

        // Consume one-shot attestation
        delete armed;
        delete armedBalances;
        delete armedApprovals;

        assembly {
            tstore(T_BAL_LEN, bLen)
            tstore(T_APP_LEN, aLen)
            tstore(T_CAP_LEN, cLen)
            tstore(T_PROT_LEN, pLen)
        }
    }

    /// @notice Called automatically by Safe AFTER executing the transaction — enforces invariants even when success == false!
    function checkAfterExecution(bytes32, bool success) external {
        if (msg.sender != safe) revert Unauthorized();

        uint256 active;
        assembly {
            active := tload(T_ACTIVE)
            tstore(T_ACTIVE, IDLE)
        }
        if (active != CHECKING) return;

        _verifyProtected();
        _verifyBalanceRules(success);
        _verifyNative(success);
        _verifyApprovalRules();
        if (success) _verifyRevocation();
        _verifySpendCaps(success);
    }

    function _requireIdle() private view {
        uint256 active;
        assembly {
            active := tload(T_ACTIVE)
        }
        if (active != IDLE) revert Reentrancy();
    }

    /// @dev Owner-protected tokens can never decrease, whether or not the inner call succeeded and whatever the
    ///      attested balance rules allow.
    function _verifyProtected() private view {
        uint256 pLen;
        assembly {
            pLen := tload(T_PROT_LEN)
        }
        for (uint256 i = 0; i < pLen; i++) {
            address pTok;
            uint256 preBal;
            uint256 base = T_PROT_BASE + i * 2;
            assembly {
                pTok := tload(base)
                preBal := tload(add(base, 1))
            }
            uint256 postBal = _bal(pTok, safe);
            if (postBal < preBal) revert ProtectedTokenDrained(pTok, preBal, postBal);
        }
    }

    /// @dev If the inner call failed, require ZERO balance loss on every tracked asset.
    function _verifyBalanceRules(bool success) private view {
        uint256 bLen;
        assembly {
            bLen := tload(T_BAL_LEN)
        }
        bool openOutflows = allowUncappedOutflows;
        for (uint256 i = 0; i < bLen; i++) {
            address tok;
            uint256 preBal;
            int256 minDelta;
            uint256 base = T_BAL_BASE + i * 3;
            assembly {
                tok := tload(base)
                preBal := tload(add(base, 1))
                minDelta := tload(add(base, 2))
            }
            uint256 postBal = _bal(tok, safe);
            if (!success) {
                if (postBal < preBal) revert UnexpectedDrainOnFailedCall(tok, preBal, postBal);
            } else {
                int256 delta = _signedDelta(postBal, preBal);
                if (delta < minDelta) revert BalancePostConditionFailed(tok, delta, minDelta);
                // Default-closed: a balance may only decrease for an asset that has a spend cap
                if (!openOutflows && postBal < preBal && !_hasCap(tok)) {
                    revert UncappedOutflow(tok, preBal - postBal);
                }
            }
        }
    }

    /// @dev Native ETH and direct transfer/transferFrom targets are always covered by the default-closed rule,
    ///      even if no balance rule names them.
    function _verifyNative(bool success) private view {
        uint256 preNative;
        address directTok;
        uint256 directPre;
        assembly {
            preNative := tload(T_PRE_NATIVE)
            directTok := tload(T_DIRECT_TOK)
            directPre := tload(T_DIRECT_PRE)
        }
        uint256 postNative = safe.balance;
        if (postNative < preNative) {
            if (!success) revert UnexpectedDrainOnFailedCall(address(0), preNative, postNative);
            if (!allowUncappedOutflows && !_hasCap(address(0))) {
                revert UncappedOutflow(address(0), preNative - postNative);
            }
        }
        if (directTok != address(0)) {
            uint256 postDirect = _bal(directTok, safe);
            if (postDirect < directPre) {
                if (!success) revert UnexpectedDrainOnFailedCall(directTok, directPre, postDirect);
                revert UncappedOutflow(directTok, directPre - postDirect);
            }
        }
    }

    function _snapshotDirectTarget(address to, bytes memory data) private view returns (address tok, uint256 preBal) {
        if (allowUncappedOutflows || data.length < 4 || to == address(0) || _hasCap(to)) {
            return (address(0), 0);
        }
        bytes4 sel = bytes4(bytes32(_word(data, 0)));
        if (sel != SEL_TRANSFER && sel != SEL_TRANSFER_FROM) return (address(0), 0);
        return (to, _bal(to, safe));
    }

    function _verifyApprovalRules() private view {
        uint256 aLen;
        assembly {
            aLen := tload(T_APP_LEN)
        }
        for (uint256 i = 0; i < aLen; i++) {
            address tok;
            address spender;
            uint256 maxAllow;
            uint256 base = T_APP_BASE + i * 3;
            assembly {
                tok := tload(base)
                spender := tload(add(base, 1))
                maxAllow := tload(add(base, 2))
            }
            uint256 actual = _allowance(tok, safe, spender);
            if (actual > maxAllow) revert ApprovalPostConditionFailed(tok, spender, actual, maxAllow);
        }
    }

    /// @dev A zero-amount `approve` to a non-allowlisted spender must really leave a zero ERC-20 allowance.
    ///      (On an ERC-721, approve(spender, 0) would approve token #0; the allowance read fails there and reverts.)
    function _verifyRevocation() private view {
        address revokeToken;
        address revokeSpender;
        assembly {
            revokeToken := tload(T_REVOKE_TOKEN)
            revokeSpender := tload(T_REVOKE_SPENDER)
        }
        if (revokeSpender != address(0) && _allowance(revokeToken, safe, revokeSpender) != 0) {
            revert RevocationNotEffective(revokeToken, revokeSpender);
        }
    }

    /// @dev Owner-set per-tx & rolling 24h spend caps.
    function _verifySpendCaps(bool success) private {
        uint256 cLen;
        assembly {
            cLen := tload(T_CAP_LEN)
        }
        for (uint256 i = 0; i < cLen; i++) {
            address cTok;
            uint256 preBal;
            uint256 base = T_CAP_BASE + i * 2;
            assembly {
                cTok := tload(base)
                preBal := tload(add(base, 1))
            }
            uint256 perTxCap = perTxSpendCap[cTok];
            uint256 dailyCap = dailySpendCap[cTok];
            if (perTxCap == 0 && dailyCap == 0) continue;

            uint256 postBal = _bal(cTok, safe);
            if (postBal >= preBal) continue;
            if (!success) revert UnexpectedDrainOnFailedCall(cTok, preBal, postBal);

            uint256 outflow = preBal - postBal;
            if (perTxCap > 0 && outflow > perTxCap) {
                revert PerTxSpendCapExceeded(cTok, outflow, perTxCap);
            }
            if (dailyCap > 0) {
                uint256 projected = _rollingSpent(cTok) + outflow;
                if (projected > dailyCap) {
                    revert DailySpendCapExceeded(cTok, projected, dailyCap);
                }
            }
            // Always record, so a daily cap added later still sees recent spending
            hourlySpent[cTok][block.timestamp / 1 hours] += outflow;
        }
    }

    function _hasCap(address token) private view returns (bool) {
        return perTxSpendCap[token] > 0 || dailySpendCap[token] > 0;
    }

    function _rollingSpent(address token) private view returns (uint256 total) {
        uint256 hourNow = block.timestamp / 1 hours;
        for (uint256 i = 0; i < ROLLING_BUCKETS; i++) {
            if (hourNow < i) break;
            total += hourlySpent[token][hourNow - i];
        }
    }

    function _isStandardErc20Selector(bytes4 sel) private pure returns (bool) {
        return sel == SEL_TRANSFER || sel == SEL_TRANSFER_FROM || sel == SEL_APPROVE
            || sel == SEL_INCREASE_ALLOWANCE || sel == SEL_DECREASE_ALLOWANCE;
    }

    /// @dev Default-deny for calls made directly to a capped token: only standard ERC-20 functions and selectors the
    ///      guard owner allowlisted. Closes non-standard approval / operator / admin functions on policy tokens.
    function _enforcePolicyTokenFunction(address to, bytes memory data) private view {
        if (!isPolicyToken(to)) return;
        bytes4 sel = data.length >= 4 ? bytes4(bytes32(_word(data, 0))) : bytes4(0);
        if (data.length >= 4 && _isStandardErc20Selector(sel)) return;
        if (allowedTokenSelectors[to][sel]) return;
        revert TokenFunctionNotAllowed(to, sel);
    }

    function _isSafeOwner(address who) private view returns (bool) {
        // Safe.isOwner(address) — 0x2f54bf6e
        (bool ok, bytes memory ret) = safe.staticcall(abi.encodeWithSelector(0x2f54bf6e, who));
        return ok && ret.length >= 32 && abi.decode(ret, (bool));
    }

    function _word(bytes memory data, uint256 offset) private pure returns (uint256 w) {
        assembly {
            w := mload(add(add(data, 0x20), offset))
        }
    }

    /// @dev Inspects Safe calldata for allowance / operator grants. Reverts on any non-zero grant for a protected
    ///      token (even to an allowlisted spender) and on any non-zero grant to a non-allowlisted spender. Returns
    ///      the spender of a zero-amount `approve` to a non-allowlisted spender so checkAfterExecution can verify it
    ///      really was an ERC-20 revocation.
    function _enforceApprovalSpender(address target, bytes memory data) private view returns (address) {
        if (data.length < 4) return address(0);
        bytes4 sel = bytes4(bytes32(_word(data, 0)));

        if (sel == SEL_APPROVE || sel == SEL_INCREASE_ALLOWANCE || sel == SEL_SET_APPROVAL_FOR_ALL) {
            if (data.length < 68) revert MalformedApprovalCall();
            address spender = address(uint160(_word(data, 4)));
            uint256 amountOrFlag = _word(data, 36);
            if (amountOrFlag != 0) {
                if (!allowedSpenders[spender]) revert SpenderNotAllowed(spender);
                if (isProtectedToken[target]) revert ProtectedTokenApprovalForbidden(target, spender);
                return address(0);
            }
            if (allowedSpenders[spender]) return address(0);
            return sel == SEL_APPROVE ? spender : address(0);
        }
        if (sel == SEL_PERMIT2_APPROVE) {
            if (data.length < 132) revert MalformedApprovalCall();
            address token = address(uint160(_word(data, 4)));
            address spender = address(uint160(_word(data, 36)));
            uint256 amount = _word(data, 68);
            if (amount != 0) {
                if (!allowedSpenders[spender]) revert SpenderNotAllowed(spender);
                if (isProtectedToken[token]) revert ProtectedTokenApprovalForbidden(token, spender);
            }
            return address(0);
        }
        if (sel == SEL_AUTHORIZE_OPERATOR) {
            if (data.length < 36) revert MalformedApprovalCall();
            address operator = address(uint160(_word(data, 4)));
            if (!allowedSpenders[operator]) revert SpenderNotAllowed(operator);
            if (isProtectedToken[target]) revert ProtectedTokenApprovalForbidden(target, operator);
        }
        return address(0);
    }

    function _bal(address token, address acct) private view returns (uint256) {
        if (token == address(0)) return acct.balance;
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, acct));
        require(ok && ret.length >= 32, "BAL_FAIL");
        return abi.decode(ret, (uint256));
    }

    function _allowance(address token, address acct, address spender) private view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0xdd62ed3e, acct, spender));
        require(ok && ret.length >= 32, "ALLOW_FAIL");
        return abi.decode(ret, (uint256));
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

    function _recover(bytes32 digest, bytes calldata sig) private pure returns (address) {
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
        if ((v != 27 && v != 28) || uint256(s) > SECP256K1_HALF_N) revert InvalidSignature();
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidSignature();
        return signer;
    }
}
