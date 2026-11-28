// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title TxFirewallSafeGuard
/// @notice Drop-in Safe (Gnosis Safe v1.3/v1.4) Guard module that refuses any transaction
///         lacking a fresh TxFirewall EIP-712 attestation AND enforces pre/post balance
///         invariants on owner-protected tokens using EIP-1153 transient storage.
contract TxFirewallSafeGuard {
    address public immutable safe;
    address public owner;
    address public trustedAttester;
    uint256 public attestNonce;

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("TxFirewallSafeGuard");
    bytes32 private constant VERSION_HASH = keccak256("1");
    bytes32 public constant SAFE_ATTESTATION_TYPEHASH = keccak256(
        "SafeAttestation(address safe,address to,uint256 value,bytes32 dataHash,uint8 operation,uint256 nonce,uint64 deadline,int256 minEthDelta,address watchedToken,int256 minTokenDelta)"
    );

    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // EIP-1153 native transient storage carrying pre-execution snapshots from checkTransaction -> checkAfterExecution
    bool private transient tActive;
    uint256 private transient tPreEth;
    int256 private transient tMinEthDelta;
    address private transient tWatchedToken;
    uint256 private transient tPreWatched;
    int256 private transient tMinWatchedDelta;

    struct PendingAttestation {
        address to;
        uint256 value;
        bytes32 dataHash;
        uint8 operation;
        uint64 deadline;
        int256 minEthDelta;
        address watchedToken;
        int256 minTokenDelta;
        bool valid;
    }

    PendingAttestation public armed;

    error Unauthorized();
    error DelegateCallBlocked();
    error MissingOrMismatchedAttestation();
    error AttestationExpired();
    error InvalidSignature();
    error EthPostConditionFailed(int256 actualDelta, int256 minDelta);
    error TokenPostConditionFailed(address token, int256 actualDelta, int256 minDelta);

    constructor(address _safe, address _owner, address _trustedAttester) {
        safe = _safe;
        owner = _owner;
        trustedAttester = _trustedAttester;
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

    function setTrustedAttester(address newAttester) external {
        if (msg.sender != owner) revert Unauthorized();
        trustedAttester = newAttester;
    }

    /// @notice Arms a one-shot TxFirewall attestation immediately before Safe.execTransaction runs
    ///         (can be submitted in a multicall or right before execution by the agent).
    function armAttestation(
        address to,
        uint256 value,
        bytes32 dataHash,
        uint8 operation,
        uint64 deadline,
        int256 minEthDelta,
        address watchedToken,
        int256 minTokenDelta,
        bytes calldata sig
    ) external {
        if (block.timestamp > deadline) revert AttestationExpired();
        uint256 n = attestNonce++;
        bytes32 structHash = keccak256(
            abi.encode(
                SAFE_ATTESTATION_TYPEHASH,
                safe,
                to,
                value,
                dataHash,
                operation,
                n,
                deadline,
                minEthDelta,
                watchedToken,
                minTokenDelta
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        if (_recover(digest, sig) != trustedAttester) revert InvalidSignature();

        armed = PendingAttestation({
            to: to,
            value: value,
            dataHash: dataHash,
            operation: operation,
            deadline: deadline,
            minEthDelta: minEthDelta,
            watchedToken: watchedToken,
            minTokenDelta: minTokenDelta,
            valid: true
        });
    }

    /// @notice Called automatically by Safe BEFORE executing any transaction.
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        uint8 operation,
        uint256,
        uint256,
        uint256,
        address,
        address payable,
        bytes memory,
        address
    ) external {
        if (msg.sender != safe) revert Unauthorized();
        if (operation != 0) revert DelegateCallBlocked();

        PendingAttestation memory a = armed;
        if (
            !a.valid ||
            a.to != to ||
            a.value != value ||
            a.dataHash != keccak256(data) ||
            a.operation != operation
        ) {
            revert MissingOrMismatchedAttestation();
        }
        if (block.timestamp > a.deadline) revert AttestationExpired();

        // Consume one-shot attestation
        delete armed;

        tActive = true;
        tPreEth = safe.balance;
        tMinEthDelta = a.minEthDelta;
        tWatchedToken = a.watchedToken;
        tPreWatched = a.watchedToken != address(0) ? _bal(a.watchedToken, safe) : 0;
        tMinWatchedDelta = a.minTokenDelta;
    }

    /// @notice Called automatically by Safe AFTER executing the transaction.
    function checkAfterExecution(bytes32, bool success) external {
        if (msg.sender != safe) revert Unauthorized();
        bool active = tActive;
        uint256 preEth = tPreEth;
        int256 minEth = tMinEthDelta;
        address wTok = tWatchedToken;
        uint256 preWatched = tPreWatched;
        int256 minTok = tMinWatchedDelta;
        tActive = false;

        if (!active || !success) return;

        int256 ethDelta = int256(safe.balance) - int256(preEth);
        if (ethDelta < minEth) revert EthPostConditionFailed(ethDelta, minEth);

        if (wTok != address(0)) {
            uint256 postWatched = _bal(wTok, safe);
            int256 tokDelta = int256(postWatched) - int256(preWatched);
            if (tokDelta < minTok) revert TokenPostConditionFailed(wTok, tokDelta, minTok);
        }
    }

    function _bal(address token, address acct) private view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, acct));
        require(ok && ret.length >= 32, "BAL_FAIL");
        return abi.decode(ret, (uint256));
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
        if (v != 27 && v != 28 || uint256(s) > SECP256K1_HALF_N) revert InvalidSignature();
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidSignature();
        return signer;
    }
}
