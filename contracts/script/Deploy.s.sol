// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "../src/TxFirewallAccount.sol";
import "../src/TxFirewallSafeGuard.sol";

interface VmScript {
    function envUint(string calldata name) external view returns (uint256);
    function envAddress(string calldata name) external view returns (address);
    function envOr(string calldata name, address defaultValue) external view returns (address);
    function envOr(string calldata name, bytes32 defaultValue) external view returns (bytes32);
    function startBroadcast(uint256 privateKey) external;
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// @title DeployAccount
/// @notice Deterministic CREATE2 deployment of the shared TxFirewallAccount EIP-7702 singleton.
///         Produces the EXACT same address on Base, Arbitrum, Optimism, and Ethereum via Arachnid's
///         deterministic deployer (0x4e59b44847b379578588920cA78FbF26c0B4956C), and permanently locks
///         the singleton implementation against standalone initialization (DEPLOYER == CREATE2 factory).
///
/// Dry-run (prints exact deterministic address without broadcasting):
///   forge script script/Deploy.s.sol:DeployAccount --rpc-url https://mainnet.base.org
///
/// Broadcast & verify on Base mainnet:
///   forge script script/Deploy.s.sol:DeployAccount \
///     --rpc-url "$RPC_BASE" \
///     --private-key "$DEPLOYER_PRIVATE_KEY" \
///     --broadcast --verify --etherscan-api-key "$BASESCAN_API_KEY"
contract DeployAccount {
    VmScript private constant VM = VmScript(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @dev Foundry's default CREATE2 deterministic deployment proxy (live on Base, Arbitrum, Optimism, Ethereum)
    address public constant CREATE2_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes32 public constant DEFAULT_SALT = keccak256("txfirewall.account.v2.1");

    function predictAddress(bytes32 salt) public pure returns (address) {
        bytes32 initCodeHash = keccak256(type(TxFirewallAccount).creationCode);
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), CREATE2_FACTORY, salt, initCodeHash)))));
    }

    function run() external returns (address deployed) {
        bytes32 salt = VM.envOr("DEPLOY_SALT", DEFAULT_SALT);
        address predicted = predictAddress(salt);

        if (predicted.code.length > 0) {
            return predicted;
        }

        VM.startBroadcast();
        TxFirewallAccount acct = new TxFirewallAccount{salt: salt}();
        VM.stopBroadcast();

        deployed = address(acct);
        require(deployed == predicted, "CREATE2 address mismatch");
        require(deployed.code.length > 0, "empty runtime bytecode");
    }
}

/// @title DeploySafeGuard
/// @notice Deterministic CREATE2 deployment of TxFirewallSafeGuard bound to a specific Safe.
///
/// Required env vars:
///   SAFE_ADDRESS      — The Safe proxy address to protect
///   GUARD_OWNER       — Off-Safe cold owner address controlling caps, allowlists, and emergency admin calls
/// Optional env vars:
///   TRUSTED_ATTESTER  — TxFirewall attester address (defaults to live zyncd.app attester 0x3655...7163)
///   DEPLOY_SALT       — Optional CREATE2 salt (defaults to keccak256("txfirewall.safeguard.v2.1"))
contract DeploySafeGuard {
    VmScript private constant VM = VmScript(address(uint160(uint256(keccak256("hevm cheat code")))));

    address public constant CREATE2_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes32 public constant DEFAULT_SALT = keccak256("txfirewall.safeguard.v2.1");
    address public constant DEFAULT_ATTESTER = 0x3655Db265a53467ab5693212e3EC5Bd7008e7163;

    function predictAddress(address safeAddr, address guardOwner, address attester, bytes32 salt)
        public
        pure
        returns (address)
    {
        bytes memory initCode = abi.encodePacked(
            type(TxFirewallSafeGuard).creationCode, abi.encode(safeAddr, guardOwner, attester)
        );
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), CREATE2_FACTORY, salt, keccak256(initCode)))))
        );
    }

    function run() external returns (address deployed) {
        address safeAddr = VM.envAddress("SAFE_ADDRESS");
        address guardOwner = VM.envAddress("GUARD_OWNER");
        address attester = VM.envOr("TRUSTED_ATTESTER", DEFAULT_ATTESTER);
        bytes32 salt = VM.envOr("DEPLOY_SALT", DEFAULT_SALT);

        address predicted = predictAddress(safeAddr, guardOwner, attester, salt);
        if (predicted.code.length > 0) {
            return predicted;
        }

        VM.startBroadcast();
        TxFirewallSafeGuard guard = new TxFirewallSafeGuard{salt: salt}(safeAddr, guardOwner, attester);
        VM.stopBroadcast();

        deployed = address(guard);
        require(deployed == predicted, "CREATE2 address mismatch");
        require(guard.safe() == safeAddr, "safe mismatch");
        require(guard.owner() == guardOwner, "owner mismatch");
        require(guard.trustedAttester() == attester, "attester mismatch");
        require(guard.enforceTargetAllowlist(), "default target allowlist off");
    }
}
