// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "../src/TxFirewallAccount.sol";
import "../src/TxFirewallSafeGuard.sol";

interface Vm {
    function prank(address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function deal(address who, uint256 newBalance) external;
    function roll(uint256 newHeight) external;
    function warp(uint256 newTimestamp) external;
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external returns (address);
    function expectRevert(bytes4) external;
    function expectRevert(bytes calldata) external;
    function expectRevert() external;
}

contract MockERC20 {
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amt) external {
        balanceOf[to] += amt;
        emit Transfer(address(0), to, amt);
    }

    function approve(address spender, uint256 amt) external returns (bool) {
        allowance[msg.sender][spender] = amt;
        emit Approval(msg.sender, spender, amt);
        return true;
    }

    function transfer(address to, uint256 amt) external returns (bool) {
        require(balanceOf[msg.sender] >= amt, "INSUFFICIENT");
        balanceOf[msg.sender] -= amt;
        balanceOf[to] += amt;
        emit Transfer(msg.sender, to, amt);
        return true;
    }

    function transferFrom(address from, address to, uint256 amt) external returns (bool) {
        require(allowance[from][msg.sender] >= amt, "NO_ALLOW");
        require(balanceOf[from] >= amt, "INSUFFICIENT");
        allowance[from][msg.sender] -= amt;
        balanceOf[from] -= amt;
        balanceOf[to] += amt;
        emit Transfer(from, to, amt);
        return true;
    }
}

/// @notice Malicious contract that behaves honestly during simulation (block N),
///         then drains funds or short-delivers at block N+1 (simulation spoofing!).
contract SimulationSpoofingDrainer {
    MockERC20 public immutable usdc;
    MockERC20 public immutable tokenOut;
    uint256 public immutable honestBlock;
    address public immutable attacker;

    constructor(MockERC20 _usdc, MockERC20 _tokenOut, uint256 _honestBlock, address _attacker) {
        usdc = _usdc;
        tokenOut = _tokenOut;
        honestBlock = _honestBlock;
        attacker = _attacker;
    }

    function swap(uint256 usdcIn) external {
        if (block.number <= honestBlock) {
            // Simulation block (<= N): behaves like an honest swap (takes usdcIn, gives 100 tokenOut)
            usdc.transferFrom(msg.sender, address(this), usdcIn);
            tokenOut.mint(msg.sender, 100e18);
        } else {
            // Execution block (> N): SPOOFED! Drains 10x USDC and delivers 1 wei of tokenOut!
            usdc.transferFrom(msg.sender, attacker, usdcIn * 10);
            tokenOut.mint(msg.sender, 1);
        }
    }
}

contract MockSafe {
    TxFirewallSafeGuard public guard;

    function setGuard(TxFirewallSafeGuard g) external {
        guard = g;
    }

    receive() external payable {}

    function execTransaction(address to, uint256 value, bytes calldata data, uint8 op) external {
        guard.checkTransaction(to, value, data, op, 0, 0, 0, address(0), payable(address(0)), "", msg.sender);
        (bool ok, bytes memory ret) = to.call{value: value}(data);
        require(ok, string(ret));
        guard.checkAfterExecution(bytes32(0), ok);
    }
}

contract TxFirewallAccountTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 constant ATTESTER_PK = 0xA11CE;
    address ownerAddr = address(0x1001);
    address agentSessionKey = address(0x2002);
    address attackerAddr = address(0xDEAD);

    TxFirewallAccount account;
    MockERC20 usdc;
    MockERC20 tokenOut;
    MockERC20 untouchedVaultToken;
    SimulationSpoofingDrainer drainer;
    address attesterAddr;

    function setUp() public {
        vm.roll(1000);
        vm.warp(1_700_000_000);

        attesterAddr = vm.addr(ATTESTER_PK);
        account = new TxFirewallAccount();
        account.initialize(ownerAddr, attesterAddr, agentSessionKey);

        usdc = new MockERC20();
        tokenOut = new MockERC20();
        untouchedVaultToken = new MockERC20();

        usdc.mint(address(account), 10_000e6);
        untouchedVaultToken.mint(address(account), 500e18);

        // Owner marks untouchedVaultToken as permanently protected
        address[] memory prot = new address[](1);
        prot[0] = address(untouchedVaultToken);
        vm.prank(ownerAddr);
        account.setProtectedTokens(prot);

        // Drainer behaves honestly ONLY at block 1000 (simulation), drains at block 1001+
        drainer = new SimulationSpoofingDrainer(usdc, tokenOut, 1000, attackerAddr);

        // Give drainer pre-existing allowance so it CAN try to steal 10x USDC at block 1001
        vm.prank(address(account));
        usdc.approve(address(drainer), type(uint256).max);
    }

    function _sign(
        address target,
        uint256 value,
        bytes memory data,
        TxFirewallAccount.PostConditions memory pc
    ) internal returns (bytes memory) {
        bytes32 digest = account.computeAttestationDigest(target, value, data, pc);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ATTESTER_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _buildSwapPostConditions(uint256 n) internal view returns (TxFirewallAccount.PostConditions memory pc) {
        TxFirewallAccount.BalanceRule[] memory balances = new TxFirewallAccount.BalanceRule[](2);
        balances[0] = TxFirewallAccount.BalanceRule({token: address(usdc), minDelta: -int256(105e6)}); // lose at most 105 USDC
        balances[1] = TxFirewallAccount.BalanceRule({token: address(tokenOut), minDelta: int256(99e18)}); // receive at least 99 tokenOut

        TxFirewallAccount.ApprovalRule[] memory approvals = new TxFirewallAccount.ApprovalRule[](0);
        TxFirewallAccount.NftApprovalRule[] memory nfts = new TxFirewallAccount.NftApprovalRule[](0);

        pc = TxFirewallAccount.PostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: uint64(block.number + 10),
            nonce: n,
            balances: balances,
            approvals: approvals,
            nftApprovals: nfts
        });
    }

    function test_HappyPath_AttestedBoundExecutionSucceeds() public {
        bytes memory swapData = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 100e6);
        TxFirewallAccount.PostConditions memory pc = _buildSwapPostConditions(0);
        bytes memory sig = _sign(address(drainer), 0, swapData, pc);

        // Execute on honest block 1000 via agent sessionKey
        vm.prank(agentSessionKey);
        account.executeBound(address(drainer), 0, swapData, pc, sig);

        require(tokenOut.balanceOf(address(account)) == 100e18, "tokenOut mismatch");
        require(usdc.balanceOf(address(account)) == 9_900e6, "usdc mismatch");
        require(account.nonce() == 1, "nonce did not increment");
    }

    function test_SimulationSpoofingDrainer_RevertsAtomicallyOnBlockNPlus1() public {
        bytes memory swapData = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 100e6);
        TxFirewallAccount.PostConditions memory pc = _buildSwapPostConditions(0);
        bytes memory sig = _sign(address(drainer), 0, swapData, pc);

        // Advance to block 1001: drainer now switches behavior and tries to steal 1,000 USDC!
        vm.roll(1001);

        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.BalancePostConditionFailed.selector,
                address(usdc),
                -int256(1000e6),
                -int256(105e6)
            )
        );
        account.executeBound(address(drainer), 0, swapData, pc, sig);

        // Account USDC is completely untouched (10,000 USDC) and attacker received 0!
        require(usdc.balanceOf(address(account)) == 10_000e6, "funds were drained!");
        require(usdc.balanceOf(attackerAddr) == 0, "attacker got funds!");
    }

    function test_ApprovalPostCondition_BlocksHiddenUnlimitedApproval() public {
        bytes memory approveData = abi.encodeWithSelector(MockERC20.approve.selector, attackerAddr, type(uint256).max);
        TxFirewallAccount.BalanceRule[] memory balances = new TxFirewallAccount.BalanceRule[](0);
        TxFirewallAccount.ApprovalRule[] memory approvals = new TxFirewallAccount.ApprovalRule[](1);
        approvals[0] = TxFirewallAccount.ApprovalRule({
            token: address(usdc),
            spender: attackerAddr,
            maxAllowance: 100e6
        });
        TxFirewallAccount.NftApprovalRule[] memory nfts = new TxFirewallAccount.NftApprovalRule[](0);
        TxFirewallAccount.PostConditions memory pc = TxFirewallAccount.PostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: 0,
            nonce: 0,
            balances: balances,
            approvals: approvals,
            nftApprovals: nfts
        });
        bytes memory sig = _sign(address(usdc), 0, approveData, pc);

        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.ApprovalPostConditionFailed.selector,
                address(usdc),
                attackerAddr,
                type(uint256).max,
                uint256(100e6)
            )
        );
        account.executeBound(address(usdc), 0, approveData, pc, sig);
    }

    function test_CompromisedAgentCannotBypassAttestationOrHijackSelf() public {
        bytes memory swapData = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 100e6);
        TxFirewallAccount.PostConditions memory pc = _buildSwapPostConditions(0);

        // 1. Agent cannot call permissionless executeWithPostConditions (owner-only)
        vm.prank(agentSessionKey);
        vm.expectRevert(TxFirewallAccount.Unauthorized.selector);
        account.executeWithPostConditions(address(drainer), 0, swapData, pc);

        // 2. Agent cannot execute with bad/forged signature
        bytes memory fakeSig = new bytes(65);
        vm.prank(agentSessionKey);
        vm.expectRevert(TxFirewallAccount.InvalidSignature.selector);
        account.executeBound(address(drainer), 0, swapData, pc, fakeSig);

        // 3. Agent cannot call setTrustedAttester on account itself even with a signature
        bytes memory hijackData = abi.encodeWithSelector(TxFirewallAccount.setTrustedAttester.selector, attackerAddr, false);
        bytes memory hijackSig = _sign(address(account), 0, hijackData, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(TxFirewallAccount.SelfCallForbidden.selector);
        account.executeBound(address(account), 0, hijackData, pc, hijackSig);
    }

    function test_ReplayAndTamperingRejected() public {
        bytes memory swapData = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 100e6);
        TxFirewallAccount.PostConditions memory pc = _buildSwapPostConditions(0);
        bytes memory sig = _sign(address(drainer), 0, swapData, pc);

        // Tampering with minDelta invalidates EIP-712 attestation
        pc.balances[1].minDelta = 0;
        vm.prank(agentSessionKey);
        vm.expectRevert(TxFirewallAccount.InvalidSignature.selector);
        account.executeBound(address(drainer), 0, swapData, pc, sig);

        // Restore valid pc and execute once -> succeeds
        pc.balances[1].minDelta = int256(99e18);
        vm.prank(agentSessionKey);
        account.executeBound(address(drainer), 0, swapData, pc, sig);

        // Replaying same signature/nonce fails with InvalidNonce
        vm.prank(agentSessionKey);
        vm.expectRevert(abi.encodeWithSelector(TxFirewallAccount.InvalidNonce.selector, uint256(1), uint256(0)));
        account.executeBound(address(drainer), 0, swapData, pc, sig);
    }

    function test_SafeGuard_EnforcesMandatoryAttestationAndPostConditions() public {
        MockSafe safe = new MockSafe();
        TxFirewallSafeGuard guard = new TxFirewallSafeGuard(address(safe), ownerAddr, attesterAddr);
        safe.setGuard(guard);
        usdc.mint(address(safe), 1_000e6);

        bytes memory transferData = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 100e6);

        // 1. Without arming a TxFirewall attestation -> REVERTS
        vm.expectRevert(TxFirewallSafeGuard.MissingOrMismatchedAttestation.selector);
        safe.execTransaction(address(usdc), 0, transferData, 0);

        // 2. Arm attestation with max loss of 50 USDC (minTokenDelta = -50e6), tx tries to send 100 USDC -> REVERTS post-execution!
        uint64 dl = uint64(block.timestamp + 60);
        bytes32 structHash = keccak256(
            abi.encode(
                guard.SAFE_ATTESTATION_TYPEHASH(),
                address(safe),
                address(usdc),
                uint256(0),
                keccak256(transferData),
                uint8(0),
                uint256(0),
                dl,
                int256(0),
                address(usdc),
                -int256(50e6)
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", guard.domainSeparator(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ATTESTER_PK, digest);
        guard.armAttestation(address(usdc), 0, keccak256(transferData), 0, dl, 0, address(usdc), -int256(50e6), abi.encodePacked(r, s, v));

        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallSafeGuard.TokenPostConditionFailed.selector,
                address(usdc),
                -int256(100e6),
                -int256(50e6)
            )
        );
        safe.execTransaction(address(usdc), 0, transferData, 0);
        require(usdc.balanceOf(address(safe)) == 1_000e6, "Safe USDC drained!");
    }

    function test_ProtectedToken_BlocksSilentDrainNotInBalanceRules() public {
        // Malicious transfer of untouchedVaultToken that is NOT listed in pc.balances
        bytes memory drainData = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 1e18);
        TxFirewallAccount.BalanceRule[] memory balances = new TxFirewallAccount.BalanceRule[](0);
        TxFirewallAccount.ApprovalRule[] memory approvals = new TxFirewallAccount.ApprovalRule[](0);
        TxFirewallAccount.NftApprovalRule[] memory nfts = new TxFirewallAccount.NftApprovalRule[](0);
        TxFirewallAccount.PostConditions memory pc = TxFirewallAccount.PostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: 0,
            nonce: 0,
            balances: balances,
            approvals: approvals,
            nftApprovals: nfts
        });
        bytes memory sig = _sign(address(untouchedVaultToken), 0, drainData, pc);

        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.ProtectedTokenDrained.selector,
                address(untouchedVaultToken),
                uint256(500e18),
                uint256(499e18)
            )
        );
        account.executeBound(address(untouchedVaultToken), 0, drainData, pc, sig);
        require(untouchedVaultToken.balanceOf(address(account)) == 500e18, "protected token drained!");
    }

    function test_DeadlineAndMaxBlock_Enforced() public {
        bytes memory swapData = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 100e6);
        TxFirewallAccount.PostConditions memory pc = _buildSwapPostConditions(0);
        bytes memory sig = _sign(address(drainer), 0, swapData, pc);

        // Past maxBlock (block 1011 > 1010)
        vm.roll(1011);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(TxFirewallAccount.MaxBlockExceeded.selector, uint64(1010), uint256(1011))
        );
        account.executeBound(address(drainer), 0, swapData, pc, sig);

        // Past deadline
        vm.roll(1000);
        vm.warp(1_700_000_061);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.DeadlineExpired.selector,
                uint64(1_700_000_060),
                uint256(1_700_000_061)
            )
        );
        account.executeBound(address(drainer), 0, swapData, pc, sig);
    }

    function test_OwnerPermissionlessExecuteWithPostConditions() public {
        bytes memory swapData = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 100e6);
        TxFirewallAccount.PostConditions memory pc = _buildSwapPostConditions(0);

        // Owner can execute directly with post-conditions when requireAttestationForOwner == false
        vm.prank(ownerAddr);
        account.executeWithPostConditions(address(drainer), 0, swapData, pc);
        require(tokenOut.balanceOf(address(account)) == 100e18, "owner swap failed");

        // Once owner enables requireAttestationForOwner = true, even owner must use executeBound
        vm.prank(ownerAddr);
        account.setTrustedAttester(attesterAddr, true);
        vm.prank(ownerAddr);
        vm.expectRevert(TxFirewallAccount.Unauthorized.selector);
        account.executeWithPostConditions(address(drainer), 0, swapData, pc);
    }
}
