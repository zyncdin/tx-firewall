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
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
}

/// @notice Minimal ERC-721-like token: approve(address,uint256) shares the ERC-20 selector but there is no allowance().
contract MockNFT {
    mapping(uint256 => address) public getApproved;

    function approve(address to, uint256 tokenId) external {
        getApproved[tokenId] = to;
    }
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

/// @notice ERC-20 with a NON-STANDARD function that grants an allowance (not approve / increaseAllowance).
contract MockWeirdToken is MockERC20 {
    function grantSpender(address spender, uint256 amt) external {
        allowance[msg.sender][spender] = amt;
    }
}

/// @notice Malicious contract that behaves honestly during simulation (block <= N),
///         then drains funds or short-delivers at execution block N+1 (simulation spoofing!).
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
            usdc.transferFrom(msg.sender, address(this), usdcIn);
            tokenOut.mint(msg.sender, 100e18);
        } else {
            usdc.transferFrom(msg.sender, attacker, usdcIn * 10);
            tokenOut.mint(msg.sender, 1);
        }
    }
}

/// @notice Models real Safe v1.3/v1.4 execTransaction semantics including self-admin calls
///         (setGuard, enableModule), handlePayment gas refunds even on inner revert, and guard hooks.
contract MockSafe {
    TxFirewallSafeGuard public guard;
    mapping(address => bool) public modules;
    mapping(address => bool) public isOwner;

    constructor() {
        isOwner[msg.sender] = true;
    }

    function addOwnerForTest(address o) external {
        isOwner[o] = true;
    }

    function setGuard(TxFirewallSafeGuard g) external {
        require(msg.sender == address(this) || address(guard) == address(0), "ONLY_SELF");
        guard = g;
    }

    address[] internal moduleList;

    function enableModule(address m) external {
        require(msg.sender == address(this), "ONLY_SELF");
        modules[m] = true;
        moduleList.push(m);
    }

    /// @dev Test-only: models a Safe that already had a module enabled before the guard was installed.
    function forceEnableModuleForTest(address m) external {
        modules[m] = true;
        moduleList.push(m);
    }

    /// @dev Same shape as Safe.getModulesPaginated (the guard only needs to know whether the list is empty).
    function getModulesPaginated(address, uint256 pageSize) external view returns (address[] memory array, address next) {
        uint256 n = moduleList.length < pageSize ? moduleList.length : pageSize;
        array = new address[](n);
        for (uint256 i = 0; i < n; i++) {
            array[i] = moduleList[i];
        }
        next = address(0x1);
    }

    receive() external payable {}

    function execTransaction(address to, uint256 value, bytes calldata data, uint8 op) external {
        execTransactionFull(to, value, data, op, 0, 0, 0, address(0), payable(address(0)));
    }

    function execTransactionFull(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 op,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver
    ) public {
        TxFirewallSafeGuard activeGuard = guard; // read once, as the real Safe does
        activeGuard.checkTransaction(
            to, value, data, op, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, "", msg.sender
        );
        (bool ok,) = to.call{value: value}(data);
        // Safe v1.3/v1.4 executes handlePayment BEFORE checkAfterExecution even when inner call returns ok == false!
        if (gasPrice > 0) {
            uint256 payment = (baseGas + safeTxGas) * gasPrice;
            address receiver = refundReceiver == address(0) ? msg.sender : address(refundReceiver);
            if (gasToken == address(0)) {
                (bool paid,) = receiver.call{value: payment}("");
                require(paid, "REFUND_FAIL");
            } else {
                require(MockERC20(gasToken).transfer(receiver, payment), "REFUND_ERC20_FAIL");
            }
        }
        activeGuard.checkAfterExecution(bytes32(0), ok);
    }
}

/// @notice The reentrancy scenario from the external review: a contract that is a Safe owner AND holds a spending
///         allowance drains the Safe, then arms and runs a NESTED Safe transaction to reset the guard's state so the
///         outer post-conditions are skipped. Safe.execTransaction itself is not reentrancy-guarded.
contract ReentrantSafeDrainer {
    MockSafe public immutable safe;
    TxFirewallSafeGuard public immutable guard;
    MockERC20 public immutable usdc;
    address public immutable nestedTarget;
    address public immutable attacker;
    uint64 public nestedDeadline;
    bytes public nestedSig;

    constructor(MockSafe s, TxFirewallSafeGuard g, MockERC20 u, address nestedTarget_, address a) {
        safe = s;
        guard = g;
        usdc = u;
        nestedTarget = nestedTarget_;
        attacker = a;
    }

    function prime(uint64 deadline, bytes calldata sig) external {
        nestedDeadline = deadline;
        nestedSig = sig;
    }

    function nestedData() public view returns (bytes memory) {
        return abi.encodeWithSelector(bytes4(0x70a08231), address(this)); // harmless balanceOf(address)
    }

    function nestedPc() public view returns (TxFirewallSafeGuard.SafePostConditions memory pc) {
        pc = TxFirewallSafeGuard.SafePostConditions({
            deadline: nestedDeadline,
            maxBlock: 0,
            nonce: 1,
            balances: new TxFirewallSafeGuard.BalanceRule[](0),
            approvals: new TxFirewallSafeGuard.ApprovalRule[](0)
        });
    }

    /// Straightforward variant: any failure propagates.
    function attack() external {
        usdc.transferFrom(address(safe), attacker, 10_000e6);
        guard.armAttestation(nestedTarget, 0, keccak256(nestedData()), 0, nestedPc(), nestedSig);
        safe.execTransaction(nestedTarget, 0, nestedData(), 0);
    }

    /// Sneaky variant: swallow the guard's refusals and return normally, hoping the outer check was disarmed anyway.
    function attackSwallowingErrors() external {
        usdc.transferFrom(address(safe), attacker, 10_000e6);
        try guard.armAttestation(nestedTarget, 0, keccak256(nestedData()), 0, nestedPc(), nestedSig) {} catch {}
        try safe.execTransaction(nestedTarget, 0, nestedData(), 0) {} catch {}
    }
}

contract TxFirewallAccountTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 constant OWNER_PK = 0x1001;
    uint256 constant AGENT_PK = 0x2002;
    uint256 constant ATTESTER_PK = 0xA11CE;

    address ownerAddr;
    address agentSessionKey;
    address attesterAddr;
    address attackerAddr = address(0xDEAD);

    TxFirewallAccount account;
    MockERC20 usdc;
    MockERC20 tokenOut;
    MockERC20 untouchedVaultToken;
    SimulationSpoofingDrainer drainer;

    function setUp() public {
        vm.roll(1000);
        vm.warp(1_700_000_000);

        ownerAddr = vm.addr(OWNER_PK);
        agentSessionKey = vm.addr(AGENT_PK);
        attesterAddr = vm.addr(ATTESTER_PK);

        account = new TxFirewallAccount();
        account.initialize(ownerAddr, attesterAddr, agentSessionKey);

        usdc = new MockERC20();
        tokenOut = new MockERC20();
        untouchedVaultToken = new MockERC20();

        usdc.mint(address(account), 10_000e6);
        untouchedVaultToken.mint(address(account), 500e18);

        address[] memory prot = new address[](1);
        prot[0] = address(untouchedVaultToken);
        vm.prank(ownerAddr);
        account.setProtectedTokens(prot);

        // Default policy is closed: session keys may only spend capped assets. Owner caps USDC generously here.
        vm.prank(ownerAddr);
        account.setSpendCap(address(usdc), 2_000e6, 5_000e6);

        drainer = new SimulationSpoofingDrainer(usdc, tokenOut, 1000, attackerAddr);

        // Targets are closed by default too: the owner allowlists the contracts the agent may call
        _allowTarget(address(usdc));
        _allowTarget(address(tokenOut));
        _allowTarget(address(untouchedVaultToken));
        _allowTarget(address(drainer));

        vm.prank(address(account));
        usdc.approve(address(drainer), type(uint256).max);
    }

    function _allowTarget(address target) internal {
        vm.prank(ownerAddr);
        account.setTargetAllowed(target, true);
    }

    /// A Safe + guard whose owner allowlisted the fixture contracts as call targets.
    function _newGuardedSafe() internal returns (MockSafe safe, TxFirewallSafeGuard guard) {
        safe = new MockSafe();
        guard = new TxFirewallSafeGuard(address(safe), ownerAddr, attesterAddr);
        safe.setGuard(guard);
        address[] memory targets = new address[](3);
        targets[0] = address(usdc);
        targets[1] = address(tokenOut);
        targets[2] = address(drainer);
        vm.prank(ownerAddr);
        guard.setTargetsAllowed(targets, true);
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

    function _signSafe(
        TxFirewallSafeGuard guard,
        address to,
        uint256 value,
        bytes memory data,
        uint8 op,
        TxFirewallSafeGuard.SafePostConditions memory pc
    ) internal returns (bytes memory) {
        bytes32 digest = guard.computeSafeAttestationDigest(to, value, keccak256(data), op, pc);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ATTESTER_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _buildSwapPostConditions(uint256 n) internal view returns (TxFirewallAccount.PostConditions memory pc) {
        TxFirewallAccount.BalanceRule[] memory balances = new TxFirewallAccount.BalanceRule[](2);
        balances[0] = TxFirewallAccount.BalanceRule({token: address(usdc), minDelta: -int256(105e6)});
        balances[1] = TxFirewallAccount.BalanceRule({token: address(tokenOut), minDelta: int256(99e18)});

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

        require(usdc.balanceOf(address(account)) == 10_000e6, "funds were drained!");
        require(usdc.balanceOf(attackerAddr) == 0, "attacker got funds!");
    }

    function test_OwnerPolicy_EnforcesSpendCapDailyCapAndTargetAllowlist() public {
        // Owner enables target allowlist + USDC caps (100 USDC/tx, 150 USDC/24h)
        vm.startPrank(ownerAddr);
        account.setPolicy(true, false);
        account.setTargetAllowed(address(drainer), true);
        account.setTargetAllowed(address(usdc), false); // the token itself is NOT a permitted target in this test
        account.setSpendCap(address(usdc), 100e6, 150e6);
        vm.stopPrank();

        // 1. Even with a VALID attester signature, calling a non-allowlisted target (usdc.transfer) REVERTS!
        bytes memory directTransfer = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 50e6);
        TxFirewallAccount.PostConditions memory pcTransfer = TxFirewallAccount.PostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: 0,
            nonce: 0,
            balances: new TxFirewallAccount.BalanceRule[](0),
            approvals: new TxFirewallAccount.ApprovalRule[](0),
            nftApprovals: new TxFirewallAccount.NftApprovalRule[](0)
        });
        bytes memory sigTransfer = _sign(address(usdc), 0, directTransfer, pcTransfer);
        vm.prank(agentSessionKey);
        vm.expectRevert(abi.encodeWithSelector(TxFirewallAccount.TargetNotAllowed.selector, address(usdc)));
        account.executeBound(address(usdc), 0, directTransfer, pcTransfer, sigTransfer);

        // 2. Allowlisted drainer swap of 120 USDC exceeds perTxSpendCap (100 USDC) -> REVERTS even with valid sig!
        bytes memory bigSwap = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 120e6);
        TxFirewallAccount.PostConditions memory pcBig = TxFirewallAccount.PostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: 0,
            nonce: 0,
            balances: new TxFirewallAccount.BalanceRule[](0),
            approvals: new TxFirewallAccount.ApprovalRule[](0),
            nftApprovals: new TxFirewallAccount.NftApprovalRule[](0)
        });
        bytes memory sigBig = _sign(address(drainer), 0, bigSwap, pcBig);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.PerTxSpendCapExceeded.selector, address(usdc), uint256(120e6), uint256(100e6)
            )
        );
        account.executeBound(address(drainer), 0, bigSwap, pcBig, sigBig);

        // 3. First 90 USDC swap succeeds (daily spent = 90/150)
        bytes memory okSwap = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 90e6);
        TxFirewallAccount.PostConditions memory pc1 = _buildSwapPostConditions(0);
        bytes memory sig1 = _sign(address(drainer), 0, okSwap, pc1);
        vm.prank(agentSessionKey);
        account.executeBound(address(drainer), 0, okSwap, pc1, sig1);

        // 4. Second 90 USDC swap within 24h exceeds dailySpendCap (180 > 150) -> REVERTS!
        TxFirewallAccount.PostConditions memory pc2 = _buildSwapPostConditions(1);
        bytes memory sig2 = _sign(address(drainer), 0, okSwap, pc2);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.DailySpendCapExceeded.selector, address(usdc), uint256(180e6), uint256(150e6)
            )
        );
        account.executeBound(address(drainer), 0, okSwap, pc2, sig2);

        // 5. Exactly 24h later the first spend is STILL inside the rolling window -> still blocked
        vm.warp(block.timestamp + 1 days + 1);
        pc2.deadline = uint64(block.timestamp + 60);
        sig2 = _sign(address(drainer), 0, okSwap, pc2);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.DailySpendCapExceeded.selector, address(usdc), uint256(180e6), uint256(150e6)
            )
        );
        account.executeBound(address(drainer), 0, okSwap, pc2, sig2);

        // 6. Once the first spend has aged out of the rolling window, the second swap succeeds
        vm.warp(block.timestamp + 1 hours);
        pc2.deadline = uint64(block.timestamp + 60);
        sig2 = _sign(address(drainer), 0, okSwap, pc2);
        vm.prank(agentSessionKey);
        account.executeBound(address(drainer), 0, okSwap, pc2, sig2);
    }

    function test_ProtectedToken_CannotBeOverriddenBySessionKeyBalanceRule() public {
        // Even if pc.balances explicitly allows losing untouchedVaultToken AND attester signs it,
        // sessionKey CANNOT drain an owner-protected token!
        bytes memory drainData = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 1e18);
        TxFirewallAccount.BalanceRule[] memory balances = new TxFirewallAccount.BalanceRule[](1);
        balances[0] = TxFirewallAccount.BalanceRule({token: address(untouchedVaultToken), minDelta: -int256(2e18)});

        TxFirewallAccount.PostConditions memory pc = TxFirewallAccount.PostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: 0,
            nonce: 0,
            balances: balances,
            approvals: new TxFirewallAccount.ApprovalRule[](0),
            nftApprovals: new TxFirewallAccount.NftApprovalRule[](0)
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

    function _sig(uint256 pk, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(pk, digest);
        return abi.encodePacked(r, s_, v);
    }

    function test_ERC1271_OwnerSignatureIsAccountBoundAndSessionKeyRejected() public {
        bytes32 digest = keccak256("EIP-3009-transferWithAuthorization");

        // Separate owner key must sign the account-bound wrapper, not the raw hash
        bytes memory wrappedOwnerSig = _sig(OWNER_PK, account.replaySafeHash(digest));
        require(account.isValidSignature(digest, wrappedOwnerSig) == bytes4(0x1626ba7e), "wrapped owner sig failed");
        require(
            account.isValidSignature(digest, _sig(OWNER_PK, digest)) == bytes4(0xffffffff),
            "raw owner sig must NOT validate (replayable across accounts)"
        );

        // Cross-account replay: a second account with the SAME owner rejects the first account's signature
        TxFirewallAccount other = new TxFirewallAccount();
        other.initialize(ownerAddr, attesterAddr, agentSessionKey);
        require(other.isValidSignature(digest, wrappedOwnerSig) == bytes4(0xffffffff), "owner sig replayed on another account");

        // Session key never validates, raw or wrapped
        require(account.isValidSignature(digest, _sig(AGENT_PK, digest)) == bytes4(0xffffffff), "sessionKey raw");
        require(
            account.isValidSignature(digest, _sig(AGENT_PK, account.replaySafeHash(digest))) == bytes4(0xffffffff),
            "sessionKey wrapped"
        );

        // NFT receiver hooks return expected selectors
        require(account.onERC721Received(address(0), address(0), 1, "") == bytes4(0x150b7a02), "721 hook");
        require(account.onERC1155Received(address(0), address(0), 1, 1, "") == bytes4(0xf23a6e61), "1155 hook");
    }

    function test_ERC1271_Eip7702RootKeySignsRawHash() public {
        // Emulate an EIP-7702 delegated EOA: the account code lives at the EOA's own address
        uint256 eoaPk = 0xE0A;
        address eoa = vm.addr(eoaPk);
        vm.etch(eoa, address(account).code);

        bytes32 digest = keccak256("usdc-transferWithAuthorization-digest");
        require(
            TxFirewallAccount(payable(eoa)).isValidSignature(digest, _sig(eoaPk, digest)) == bytes4(0x1626ba7e),
            "root EOA key must validate over the raw hash"
        );
        require(
            TxFirewallAccount(payable(eoa)).isValidSignature(digest, _sig(AGENT_PK, digest)) == bytes4(0xffffffff),
            "other keys must not validate"
        );
    }

    function _emptyPc(uint256 n) internal view returns (TxFirewallAccount.PostConditions memory pc) {
        pc = TxFirewallAccount.PostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: 0,
            nonce: n,
            balances: new TxFirewallAccount.BalanceRule[](0),
            approvals: new TxFirewallAccount.ApprovalRule[](0),
            nftApprovals: new TxFirewallAccount.NftApprovalRule[](0)
        });
    }

    /// Regression for the review finding: an attested approval used to bypass spend caps and protectedTokens.
    function test_SessionKeyApprovalsOnlyToAllowlistedSpenders() public {
        // Owner turns on every restraint for USDC
        address[] memory prot = new address[](2);
        prot[0] = address(untouchedVaultToken);
        prot[1] = address(usdc);
        vm.startPrank(ownerAddr);
        account.setProtectedTokens(prot);
        account.setSpendCap(address(usdc), 100e6, 200e6);
        vm.stopPrank();

        TxFirewallAccount.PostConditions memory pc = _emptyPc(0);

        // approve(attacker, max) with a VALID attestation -> blocked on-chain
        bytes memory approveMax = abi.encodeWithSelector(MockERC20.approve.selector, attackerAddr, type(uint256).max);
        bytes memory sig = _sign(address(usdc), 0, approveMax, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(abi.encodeWithSelector(TxFirewallAccount.SpenderNotAllowed.selector, attackerAddr));
        account.executeBound(address(usdc), 0, approveMax, pc, sig);

        // increaseAllowance on the capped token -> blocked by the spender allowlist
        bytes memory incAllow = abi.encodeWithSelector(bytes4(0x39509351), attackerAddr, uint256(1));
        bytes memory incSig = _sign(address(usdc), 0, incAllow, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(abi.encodeWithSelector(TxFirewallAccount.SpenderNotAllowed.selector, attackerAddr));
        account.executeBound(address(usdc), 0, incAllow, pc, incSig);

        // setApprovalForAll(true) / Permit2 approve / ERC-777 authorizeOperator on ANY contract -> blocked
        // (tokenOut is neither capped nor protected, so this is the spender allowlist acting on its own)
        bytes[3] memory grants = [
            abi.encodeWithSelector(bytes4(0xa22cb465), attackerAddr, true),
            abi.encodeWithSelector(bytes4(0x87517c45), address(usdc), attackerAddr, uint160(1), uint48(0)),
            abi.encodeWithSelector(bytes4(0x959b8c3f), attackerAddr)
        ];
        for (uint256 i = 0; i < grants.length; i++) {
            bytes memory gSig = _sign(address(tokenOut), 0, grants[i], pc);
            vm.prank(agentSessionKey);
            vm.expectRevert(abi.encodeWithSelector(TxFirewallAccount.SpenderNotAllowed.selector, attackerAddr));
            account.executeBound(address(tokenOut), 0, grants[i], pc, gSig);
        }
        require(usdc.allowance(address(account), attackerAddr) == 0, "allowance leaked");

        // ERC-721 trick: approve(attacker, 0) looks like a revocation but approves token #0 -> blocked
        MockNFT nft = new MockNFT();
        _allowTarget(address(nft));
        bytes memory nftApprove = abi.encodeWithSelector(MockNFT.approve.selector, attackerAddr, uint256(0));
        bytes memory nftSig = _sign(address(nft), 0, nftApprove, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(TxFirewallAccount.AllowanceReadFailed.selector, address(nft), attackerAddr)
        );
        account.executeBound(address(nft), 0, nftApprove, pc, nftSig);
        require(nft.getApproved(0) == address(0), "NFT #0 approved to attacker");

        // A genuine ERC-20 revocation to a non-allowlisted spender is always allowed
        bytes memory revoke = abi.encodeWithSelector(MockERC20.approve.selector, address(drainer), uint256(0));
        bytes memory revokeSig = _sign(address(usdc), 0, revoke, pc);
        vm.prank(agentSessionKey);
        account.executeBound(address(usdc), 0, revoke, pc, revokeSig);
        require(usdc.allowance(address(account), address(drainer)) == 0, "revocation failed");

        // Owner allowlists a router: while USDC is still in protectedTokens, approving EVEN an allowlisted router reverts!
        address router = address(0xA11ced);
        vm.prank(ownerAddr);
        account.setSpenderAllowed(router, true);
        bytes memory approveRouter = abi.encodeWithSelector(MockERC20.approve.selector, router, uint256(50e6));
        TxFirewallAccount.PostConditions memory pc1 = _emptyPc(1);
        bytes memory routerSig = _sign(address(usdc), 0, approveRouter, pc1);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(TxFirewallAccount.ProtectedTokenApprovalForbidden.selector, address(usdc), router)
        );
        account.executeBound(address(usdc), 0, approveRouter, pc1, routerSig);

        // Once owner removes USDC from protectedTokens (keeping only untouchedVaultToken protected), approving router succeeds
        address[] memory protVaultOnly = new address[](1);
        protVaultOnly[0] = address(untouchedVaultToken);
        vm.prank(ownerAddr);
        account.setProtectedTokens(protVaultOnly);
        vm.prank(agentSessionKey);
        account.executeBound(address(usdc), 0, approveRouter, pc1, routerSig);
        require(usdc.allowance(address(account), router) == 50e6, "allowlisted approval failed");
    }

    function test_UncappedOutflowsDeniedByDefault() public {
        MockERC20 other = new MockERC20();
        other.mint(address(account), 1_000e18);
        vm.deal(address(account), 5 ether);
        _allowTarget(address(other));
        _allowTarget(attackerAddr); // plain ETH recipient

        // ERC-20 with no cap: transfer by session key is denied even though the attester bounded it
        bytes memory xfer = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 10e18);
        TxFirewallAccount.PostConditions memory pc = _emptyPc(0);
        pc.balances = new TxFirewallAccount.BalanceRule[](1);
        pc.balances[0] = TxFirewallAccount.BalanceRule({token: address(other), minDelta: -int256(11e18)});
        bytes memory sig = _sign(address(other), 0, xfer, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(abi.encodeWithSelector(TxFirewallAccount.UncappedOutflow.selector, address(other), uint256(10e18)));
        account.executeBound(address(other), 0, xfer, pc, sig);

        // Native ETH with no cap: denied even when no balance rule mentions ETH
        TxFirewallAccount.PostConditions memory pcEth = _emptyPc(0);
        bytes memory ethSig = _sign(attackerAddr, 1 ether, "", pcEth);
        vm.prank(agentSessionKey);
        vm.expectRevert(abi.encodeWithSelector(TxFirewallAccount.UncappedOutflow.selector, address(0), uint256(1 ether)));
        account.executeBound(attackerAddr, 1 ether, "", pcEth, ethSig);

        // Owner caps ETH at 0.5/tx: 1 ETH is over the cap, 0.4 ETH passes
        vm.prank(ownerAddr);
        account.setSpendCap(address(0), 0.5 ether, 1 ether);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(TxFirewallAccount.PerTxSpendCapExceeded.selector, address(0), uint256(1 ether), uint256(0.5 ether))
        );
        account.executeBound(attackerAddr, 1 ether, "", pcEth, ethSig);

        bytes memory ethSig2 = _sign(attackerAddr, 0.4 ether, "", pcEth);
        vm.prank(agentSessionKey);
        account.executeBound(attackerAddr, 0.4 ether, "", pcEth, ethSig2);
        require(attackerAddr.balance == 0.4 ether, "capped ETH send failed");

        // Explicit owner opt-out re-opens uncapped assets
        vm.prank(ownerAddr);
        account.setAllowUncappedOutflows(true);
        pc.nonce = 1;
        sig = _sign(address(other), 0, xfer, pc);
        vm.prank(agentSessionKey);
        account.executeBound(address(other), 0, xfer, pc, sig);
        require(other.balanceOf(attackerAddr) == 10e18, "opt-out transfer failed");
    }

    /// A capped / protected token may only be called through standard ERC-20 functions unless the owner opts in,
    /// so a token's own non-standard approval function cannot be used to get around the spender allowlist.
    function test_PolicyToken_NonStandardFunctionsDeniedByDefault() public {
        MockWeirdToken weird = new MockWeirdToken();
        weird.mint(address(account), 1_000e18);
        _allowTarget(address(weird));
        vm.prank(ownerAddr);
        account.setSpendCap(address(weird), 10e18, 20e18);
        require(account.isPolicyToken(address(weird)), "capped token should be a policy token");

        TxFirewallAccount.PostConditions memory pc = _emptyPc(0);

        // Non-standard allowance grant on a capped token, with a VALID attestation -> denied on-chain
        bytes memory grant = abi.encodeWithSelector(MockWeirdToken.grantSpender.selector, attackerAddr, type(uint256).max);
        bytes memory sig = _sign(address(weird), 0, grant, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.TokenFunctionNotAllowed.selector, address(weird), MockWeirdToken.grantSpender.selector
            )
        );
        account.executeBound(address(weird), 0, grant, pc, sig);
        require(weird.allowance(address(account), attackerAddr) == 0, "non-standard grant leaked an allowance");
        require(!account.isTokenCallAllowed(address(weird), MockWeirdToken.grantSpender.selector), "view mismatch");

        // Same for a protected (not capped) token, and for empty calldata
        bytes memory grantVault = abi.encodeWithSelector(MockWeirdToken.grantSpender.selector, attackerAddr, uint256(1));
        bytes memory vaultSig = _sign(address(untouchedVaultToken), 0, grantVault, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.TokenFunctionNotAllowed.selector,
                address(untouchedVaultToken),
                MockWeirdToken.grantSpender.selector
            )
        );
        account.executeBound(address(untouchedVaultToken), 0, grantVault, pc, vaultSig);

        bytes memory emptySig = _sign(address(weird), 0, "", pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(TxFirewallAccount.TokenFunctionNotAllowed.selector, address(weird), bytes4(0))
        );
        account.executeBound(address(weird), 0, "", pc, emptySig);

        // A standard transfer within the cap still works
        bytes memory xfer = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 5e18);
        bytes memory xferSig = _sign(address(weird), 0, xfer, pc);
        vm.prank(agentSessionKey);
        account.executeBound(address(weird), 0, xfer, pc, xferSig);
        require(weird.balanceOf(attackerAddr) == 5e18, "standard transfer failed");

        // The same function on a token that is NOT under owner policy is not restricted by this rule
        require(account.isTokenCallAllowed(address(tokenOut), MockWeirdToken.grantSpender.selector), "non-policy target restricted");

        // Owner can explicitly allow an extra function (e.g. WETH deposit/withdraw)
        vm.prank(ownerAddr);
        account.setTokenFunctionAllowed(address(weird), MockWeirdToken.grantSpender.selector, true);
        TxFirewallAccount.PostConditions memory pc1 = _emptyPc(1);
        bytes memory sig1 = _sign(address(weird), 0, grant, pc1);
        vm.prank(agentSessionKey);
        account.executeBound(address(weird), 0, grant, pc1, sig1);
        require(weird.allowance(address(account), attackerAddr) == type(uint256).max, "owner-allowed function failed");
    }

    /// Regression: a fixed 24h window let 2x the cap out across a window boundary.
    function test_RollingDailyCap_NoBurstAcrossWindowBoundary() public {
        vm.startPrank(ownerAddr);
        account.setSpendCap(address(usdc), 100e6, 150e6);
        account.setAllowUncappedOutflows(false);
        vm.stopPrank();
        uint256 t0 = block.timestamp;

        // t0: spend 90
        bytes memory swap90 = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 90e6);
        TxFirewallAccount.PostConditions memory pc = _buildSwapPostConditions(0);
        bytes memory sig = _sign(address(drainer), 0, swap90, pc);
        vm.prank(agentSessionKey);
        account.executeBound(address(drainer), 0, swap90, pc, sig);

        // t0 + 23h: spend 60 (total 150 = cap)
        vm.warp(t0 + 23 hours);
        bytes memory swap60 = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 60e6);
        pc = _buildSwapPostConditions(1);
        sig = _sign(address(drainer), 0, swap60, pc);
        vm.prank(agentSessionKey);
        account.executeBound(address(drainer), 0, swap60, pc, sig);

        // t0 + 24h + 1s: a fixed window would have reset here and allowed another 150. Rolling window: blocked.
        vm.warp(t0 + 24 hours + 1);
        pc = _buildSwapPostConditions(2);
        sig = _sign(address(drainer), 0, swap90, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.DailySpendCapExceeded.selector, address(usdc), uint256(240e6), uint256(150e6)
            )
        );
        account.executeBound(address(drainer), 0, swap90, pc, sig);

        // t0 + 26h: the first 90 has aged out; 60 remains in the window, so 90 more fits exactly
        vm.warp(t0 + 26 hours);
        pc = _buildSwapPostConditions(2);
        sig = _sign(address(drainer), 0, swap90, pc);
        vm.prank(agentSessionKey);
        account.executeBound(address(drainer), 0, swap90, pc, sig);
        (,, uint256 spent) = account.getSpendCap(address(usdc));
        require(spent == 150e6, "rolling spend accounting mismatch");
    }

    function test_ApprovalPostCondition_BlocksHiddenUnlimitedApproval() public {
        bytes memory approveData = abi.encodeWithSelector(MockERC20.approve.selector, attackerAddr, type(uint256).max);
        TxFirewallAccount.ApprovalRule[] memory approvals = new TxFirewallAccount.ApprovalRule[](1);
        approvals[0] = TxFirewallAccount.ApprovalRule({
            token: address(usdc),
            spender: attackerAddr,
            maxAllowance: 100e6
        });
        TxFirewallAccount.PostConditions memory pc = TxFirewallAccount.PostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: 0,
            nonce: 0,
            balances: new TxFirewallAccount.BalanceRule[](0),
            approvals: approvals,
            nftApprovals: new TxFirewallAccount.NftApprovalRule[](0)
        });
        bytes memory sig = _sign(address(usdc), 0, approveData, pc);

        // Even for an owner-allowlisted spender, the attested maxAllowance still caps the approval
        vm.prank(ownerAddr);
        account.setSpenderAllowed(attackerAddr, true);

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

        vm.prank(agentSessionKey);
        vm.expectRevert(TxFirewallAccount.Unauthorized.selector);
        account.executeWithPostConditions(address(drainer), 0, swapData, pc);

        bytes memory fakeSig = new bytes(65);
        vm.prank(agentSessionKey);
        vm.expectRevert(TxFirewallAccount.InvalidSignature.selector);
        account.executeBound(address(drainer), 0, swapData, pc, fakeSig);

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

        pc.balances[1].minDelta = 0;
        vm.prank(agentSessionKey);
        vm.expectRevert(TxFirewallAccount.InvalidSignature.selector);
        account.executeBound(address(drainer), 0, swapData, pc, sig);

        pc.balances[1].minDelta = int256(99e18);
        vm.prank(agentSessionKey);
        account.executeBound(address(drainer), 0, swapData, pc, sig);

        vm.prank(agentSessionKey);
        vm.expectRevert(abi.encodeWithSelector(TxFirewallAccount.InvalidNonce.selector, uint256(1), uint256(0)));
        account.executeBound(address(drainer), 0, swapData, pc, sig);
    }

    function test_SafeGuard_BlocksSelfCallsRefundDrainsAndEnforcesMultiTokenSwap() public {
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        usdc.mint(address(safe), 2_000e6);

        // Default policy is closed: guard owner caps USDC so the Safe can spend it
        vm.prank(ownerAddr);
        guard.setSpendCap(address(usdc), 1_500e6, 1_800e6);

        // Give drainer allowance from Safe
        vm.prank(address(safe));
        usdc.approve(address(drainer), type(uint256).max);

        // 1. Safe self-calls (setGuard(0) & enableModule(attacker)) MUST BE BLOCKED both in armAttestation & checkTransaction!
        bytes memory disableGuardData = abi.encodeWithSelector(MockSafe.setGuard.selector, address(0));
        bytes memory enableModData = abi.encodeWithSelector(MockSafe.enableModule.selector, attackerAddr);

        TxFirewallSafeGuard.SafePostConditions memory emptyPc = TxFirewallSafeGuard.SafePostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: 0,
            nonce: 0,
            balances: new TxFirewallSafeGuard.BalanceRule[](0),
            approvals: new TxFirewallSafeGuard.ApprovalRule[](0)
        });

        bytes memory badSelfSig = _signSafe(guard, address(safe), 0, disableGuardData, 0, emptyPc);
        vm.expectRevert(TxFirewallSafeGuard.SelfOrGuardCallBlocked.selector);
        guard.armAttestation(address(safe), 0, keccak256(disableGuardData), 0, emptyPc, badSelfSig);

        vm.expectRevert(TxFirewallSafeGuard.SelfOrGuardCallBlocked.selector);
        safe.execTransaction(address(safe), 0, disableGuardData, 0);

        vm.expectRevert(TxFirewallSafeGuard.SelfOrGuardCallBlocked.selector);
        safe.execTransaction(address(safe), 0, enableModData, 0);

        // 2. Non-zero gasPrice / refundReceiver drain MUST BE BLOCKED!
        bytes memory swapData = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 100e6);
        vm.expectRevert(TxFirewallSafeGuard.GasRefundForbidden.selector);
        safe.execTransactionFull(address(drainer), 0, swapData, 0, 100_000, 100_000, 1 gwei, address(usdc), payable(attackerAddr));

        // 3. Multi-token swap enforces BOTH usdc max-loss (-105 USDC) AND tokenOut min-receive (+99e18) simultaneously!
        TxFirewallSafeGuard.BalanceRule[] memory bRules = new TxFirewallSafeGuard.BalanceRule[](2);
        bRules[0] = TxFirewallSafeGuard.BalanceRule({token: address(usdc), minDelta: -int256(105e6)});
        bRules[1] = TxFirewallSafeGuard.BalanceRule({token: address(tokenOut), minDelta: int256(99e18)});
        TxFirewallSafeGuard.SafePostConditions memory swapPc = TxFirewallSafeGuard.SafePostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: uint64(block.number + 10),
            nonce: 0,
            balances: bRules,
            approvals: new TxFirewallSafeGuard.ApprovalRule[](0)
        });
        bytes memory sig0 = _signSafe(guard, address(drainer), 0, swapData, 0, swapPc);

        // An outsider holding a valid attestation cannot arm it (no nonce burning / overwriting pending attestations)
        vm.prank(attackerAddr);
        vm.expectRevert(TxFirewallSafeGuard.Unauthorized.selector);
        guard.armAttestation(address(drainer), 0, keccak256(swapData), 0, swapPc, sig0);
        require(guard.attestNonce() == 0, "outsider burned the attestation nonce");

        guard.armAttestation(address(drainer), 0, keccak256(swapData), 0, swapPc, sig0);
        safe.execTransaction(address(drainer), 0, swapData, 0);
        require(usdc.balanceOf(address(safe)) == 1_900e6, "Safe USDC mismatch");
        require(tokenOut.balanceOf(address(safe)) == 100e18, "Safe tokenOut mismatch");

        // 4. Advance to block 1001 (drainer spoofs and steals 1,000 USDC!) -> reverts on BalancePostConditionFailed, funds untouched!
        swapPc.nonce = 1;
        bytes memory sig1 = _signSafe(guard, address(drainer), 0, swapData, 0, swapPc);
        guard.armAttestation(address(drainer), 0, keccak256(swapData), 0, swapPc, sig1);
        vm.roll(1001);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallSafeGuard.BalancePostConditionFailed.selector,
                address(usdc),
                -int256(1000e6),
                -int256(105e6)
            )
        );
        safe.execTransaction(address(drainer), 0, swapData, 0);
        require(usdc.balanceOf(address(safe)) == 1_900e6, "Safe USDC drained on spoof!");
    }

    function test_DeadlineAndMaxBlock_Enforced() public {
        bytes memory swapData = abi.encodeWithSelector(SimulationSpoofingDrainer.swap.selector, 100e6);
        TxFirewallAccount.PostConditions memory pc = _buildSwapPostConditions(0);
        bytes memory sig = _sign(address(drainer), 0, swapData, pc);

        vm.roll(1011);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(TxFirewallAccount.MaxBlockExceeded.selector, uint64(1010), uint256(1011))
        );
        account.executeBound(address(drainer), 0, swapData, pc, sig);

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

        vm.prank(ownerAddr);
        account.executeWithPostConditions(address(drainer), 0, swapData, pc);
        require(tokenOut.balanceOf(address(account)) == 100e18, "owner swap failed");

        vm.prank(ownerAddr);
        account.setTrustedAttester(attesterAddr, true);
        vm.prank(ownerAddr);
        vm.expectRevert(TxFirewallAccount.Unauthorized.selector);
        account.executeWithPostConditions(address(drainer), 0, swapData, pc);
    }

    function _safePc(uint256 n) internal view returns (TxFirewallSafeGuard.SafePostConditions memory pc) {
        pc = TxFirewallSafeGuard.SafePostConditions({
            deadline: uint64(block.timestamp + 60),
            maxBlock: 0,
            nonce: n,
            balances: new TxFirewallSafeGuard.BalanceRule[](0),
            approvals: new TxFirewallSafeGuard.ApprovalRule[](0)
        });
    }

    function _usdcLossPc(uint256 n, uint256 maxLoss)
        internal
        view
        returns (TxFirewallSafeGuard.SafePostConditions memory pc)
    {
        pc = _safePc(n);
        pc.balances = new TxFirewallSafeGuard.BalanceRule[](1);
        pc.balances[0] = TxFirewallSafeGuard.BalanceRule({token: address(usdc), minDelta: -int256(maxLoss)});
    }

    function _armUsdc(TxFirewallSafeGuard guard, bytes memory data, TxFirewallSafeGuard.SafePostConditions memory pc)
        internal
    {
        bytes memory sig = _signSafe(guard, address(usdc), 0, data, 0, pc);
        guard.armAttestation(address(usdc), 0, keccak256(data), 0, pc, sig);
    }

    function test_SafeGuard_DefaultClosedOutflowsAndSpenderAllowlist() public {
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        usdc.mint(address(safe), 2_000e6);

        // 1. No cap configured -> an attested USDC transfer is refused on-chain (default closed)
        bytes memory xfer = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 100e6);
        _armUsdc(guard, xfer, _usdcLossPc(0, 101e6));
        vm.expectRevert(abi.encodeWithSelector(TxFirewallSafeGuard.UncappedOutflow.selector, address(usdc), uint256(100e6)));
        safe.execTransaction(address(usdc), 0, xfer, 0);

        // 2. Attested approve(attacker, max) -> refused on-chain (spender not allowlisted), even with a cap in place
        vm.prank(ownerAddr);
        guard.setSpendCap(address(usdc), 100e6, 150e6);
        bytes memory approveMax = abi.encodeWithSelector(MockERC20.approve.selector, attackerAddr, type(uint256).max);
        _armUsdc(guard, approveMax, _safePc(1));
        vm.expectRevert(abi.encodeWithSelector(TxFirewallSafeGuard.SpenderNotAllowed.selector, attackerAddr));
        safe.execTransaction(address(usdc), 0, approveMax, 0);
        require(usdc.allowance(address(safe), attackerAddr) == 0, "Safe allowance leaked");

        // 3. With the cap in place the same transfer now succeeds
        _armUsdc(guard, xfer, _usdcLossPc(2, 101e6));
        safe.execTransaction(address(usdc), 0, xfer, 0);
        require(usdc.balanceOf(attackerAddr) == 100e6, "capped transfer failed");
    }

    function test_SafeGuard_RollingDailyCap_NoBurstAcrossWindowBoundary() public {
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        usdc.mint(address(safe), 2_000e6);
        vm.prank(ownerAddr);
        guard.setSpendCap(address(usdc), 100e6, 150e6);
        uint256 t0 = block.timestamp;

        bytes memory xfer100 = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 100e6);
        bytes memory xfer50 = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 50e6);

        _armUsdc(guard, xfer100, _usdcLossPc(0, 101e6));
        safe.execTransaction(address(usdc), 0, xfer100, 0);

        vm.warp(t0 + 23 hours);
        _armUsdc(guard, xfer50, _usdcLossPc(1, 51e6));
        safe.execTransaction(address(usdc), 0, xfer50, 0);

        // A fixed window would have reset here; the rolling window still holds both spends
        vm.warp(t0 + 24 hours + 1);
        _armUsdc(guard, xfer50, _usdcLossPc(2, 51e6));
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallSafeGuard.DailySpendCapExceeded.selector, address(usdc), uint256(200e6), uint256(150e6)
            )
        );
        safe.execTransaction(address(usdc), 0, xfer50, 0);
        require(usdc.balanceOf(attackerAddr) == 150e6, "rolling cap exceeded");
    }

    function test_SafeGuard_RefusesToOperateWhileModulesAreEnabled() public {
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        usdc.mint(address(safe), 1_000e6);
        vm.prank(ownerAddr);
        guard.setSpendCap(address(usdc), 100e6, 150e6);
        require(!guard.safeHasModules(), "fresh Safe should have no modules");

        // A module that was enabled before the guard was installed runs without consulting the guard at all
        safe.forceEnableModuleForTest(attackerAddr);
        require(guard.safeHasModules(), "module not detected");

        bytes memory xfer = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 10e6);
        _armUsdc(guard, xfer, _usdcLossPc(0, 11e6));
        vm.expectRevert(TxFirewallSafeGuard.ModulesEnabledOnSafe.selector);
        safe.execTransaction(address(usdc), 0, xfer, 0);

        // Only the guard owner can accept the risk
        vm.prank(attackerAddr);
        vm.expectRevert(TxFirewallSafeGuard.Unauthorized.selector);
        guard.setAllowModules(true);

        vm.prank(ownerAddr);
        guard.setAllowModules(true);
        _armUsdc(guard, xfer, _usdcLossPc(1, 11e6));
        safe.execTransaction(address(usdc), 0, xfer, 0);
        require(usdc.balanceOf(attackerAddr) == 10e6, "transfer after explicit module acceptance failed");
    }

    function test_SafeGuard_PolicyTokenNonStandardFunctionsDenied() public {
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        MockWeirdToken weird = new MockWeirdToken();
        weird.mint(address(safe), 1_000e18);
        vm.startPrank(ownerAddr);
        guard.setTargetAllowed(address(weird), true);
        guard.setSpendCap(address(weird), 10e18, 20e18);
        vm.stopPrank();

        bytes memory grant = abi.encodeWithSelector(MockWeirdToken.grantSpender.selector, attackerAddr, type(uint256).max);
        TxFirewallSafeGuard.SafePostConditions memory pc = _safePc(0);
        bytes memory sig = _signSafe(guard, address(weird), 0, grant, 0, pc);
        guard.armAttestation(address(weird), 0, keccak256(grant), 0, pc, sig);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallSafeGuard.TokenFunctionNotAllowed.selector, address(weird), MockWeirdToken.grantSpender.selector
            )
        );
        safe.execTransaction(address(weird), 0, grant, 0);
        require(weird.allowance(address(safe), attackerAddr) == 0, "non-standard grant leaked an allowance");
        require(!guard.isTokenCallAllowed(address(weird), MockWeirdToken.grantSpender.selector), "view mismatch");
    }

    // =====================================================================================
    // Regression tests for the external review findings
    // =====================================================================================

    /// Finding 1 (critical): a nested Safe transaction used to overwrite the guard's snapshots and clear its state,
    /// so the OUTER transaction's post-conditions and spend caps were skipped.
    function test_SafeGuard_NestedSafeTransactionCannotDisarmOuterChecks() public {
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        usdc.mint(address(safe), 10_000e6);
        vm.prank(ownerAddr);
        guard.setSpendCap(address(usdc), 100e6, 150e6);

        ReentrantSafeDrainer d = new ReentrantSafeDrainer(safe, guard, usdc, address(tokenOut), attackerAddr);
        safe.addOwnerForTest(address(d)); // the colluding owner
        vm.prank(ownerAddr);
        guard.setTargetAllowed(address(d), true);
        vm.prank(address(safe));
        usdc.approve(address(d), type(uint256).max); // pre-existing allowance

        // Nested attestation (nonce 1) for a harmless call, prepared in advance
        d.prime(uint64(block.timestamp + 60), "");
        d.prime(uint64(block.timestamp + 60), _signSafe(guard, address(tokenOut), 0, d.nestedData(), 0, d.nestedPc()));

        // Outer attestation: calling the contract must not cost the Safe any USDC
        TxFirewallSafeGuard.SafePostConditions memory outerPc = _usdcLossPc(0, 0);

        // Variant A: the nested arm reverts with Reentrancy, which unwinds the drain inside the inner call
        bytes memory attackData = abi.encodeWithSelector(ReentrantSafeDrainer.attack.selector);
        bytes memory sigA = _signSafe(guard, address(d), 0, attackData, 0, outerPc);
        guard.armAttestation(address(d), 0, keccak256(attackData), 0, outerPc, sigA);
        safe.execTransaction(address(d), 0, attackData, 0); // inner call fails; the Safe tx itself completes
        require(usdc.balanceOf(attackerAddr) == 0, "variant A: attacker received funds");
        require(usdc.balanceOf(address(safe)) == 10_000e6, "variant A: Safe lost funds");
        require(guard.attestNonce() == 1, "variant A: nested attestation was armed");

        // Variant B: the attacker swallows the guard's refusals and returns normally. The outer snapshot is intact,
        // so the outer post-condition catches the drain and the whole Safe transaction reverts.
        bytes memory sneakyData = abi.encodeWithSelector(ReentrantSafeDrainer.attackSwallowingErrors.selector);
        outerPc = _usdcLossPc(1, 0);
        bytes memory sigB = _signSafe(guard, address(d), 0, sneakyData, 0, outerPc);
        guard.armAttestation(address(d), 0, keccak256(sneakyData), 0, outerPc, sigB);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallSafeGuard.BalancePostConditionFailed.selector, address(usdc), -int256(10_000e6), int256(0)
            )
        );
        safe.execTransaction(address(d), 0, sneakyData, 0);
        require(usdc.balanceOf(attackerAddr) == 0, "variant B: attacker received funds");
        require(usdc.balanceOf(address(safe)) == 10_000e6, "variant B: Safe lost funds");
    }

    /// The guard's entry points refuse to run while a Safe transaction is being checked.
    function test_SafeGuard_EntryPointsRevertWhileChecking() public {
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        usdc.mint(address(safe), 1_000e6);
        vm.prank(ownerAddr);
        guard.setSpendCap(address(usdc), 100e6, 150e6);
        bytes memory xfer = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 10e6);
        _armUsdc(guard, xfer, _usdcLossPc(0, 11e6));

        // Simulate being inside Safe.execTransaction: checkTransaction has run, checkAfterExecution has not
        vm.prank(address(safe));
        guard.checkTransaction(address(usdc), 0, xfer, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this));

        vm.prank(address(safe));
        vm.expectRevert(TxFirewallSafeGuard.Reentrancy.selector);
        guard.checkTransaction(address(usdc), 0, xfer, 0, 0, 0, 0, address(0), payable(address(0)), "", address(this));

        TxFirewallSafeGuard.SafePostConditions memory pc = _usdcLossPc(1, 11e6);
        bytes memory sig = _signSafe(guard, address(usdc), 0, xfer, 0, pc);
        vm.expectRevert(TxFirewallSafeGuard.Reentrancy.selector);
        guard.armAttestation(address(usdc), 0, keccak256(xfer), 0, pc, sig);

        // Once the outer check finishes, the guard is usable again
        vm.prank(address(safe));
        guard.checkAfterExecution(bytes32(0), true);
        guard.armAttestation(address(usdc), 0, keccak256(xfer), 0, pc, sig);
    }

    /// Finding 2: the Safe guard had no protected-token list.
    function test_SafeGuard_ProtectedTokensNeverDecrease() public {
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        MockERC20 vault = new MockERC20();
        vault.mint(address(safe), 500e18);
        address[] memory prot = new address[](1);
        prot[0] = address(vault);
        vm.startPrank(ownerAddr);
        guard.setProtectedTokens(prot);
        guard.setTargetAllowed(address(vault), true);
        guard.setAllowUncappedOutflows(true); // even with uncapped outflows explicitly opened...
        vm.stopPrank();
        require(guard.isPolicyToken(address(vault)), "protected token should be a policy token");

        // ...and even when the attestation explicitly allows the loss, a protected token cannot leave
        bytes memory xfer = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 1e18);
        TxFirewallSafeGuard.SafePostConditions memory pc = _safePc(0);
        pc.balances = new TxFirewallSafeGuard.BalanceRule[](1);
        pc.balances[0] = TxFirewallSafeGuard.BalanceRule({token: address(vault), minDelta: -int256(2e18)});
        bytes memory sig = _signSafe(guard, address(vault), 0, xfer, 0, pc);
        guard.armAttestation(address(vault), 0, keccak256(xfer), 0, pc, sig);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallSafeGuard.ProtectedTokenDrained.selector, address(vault), uint256(500e18), uint256(499e18)
            )
        );
        safe.execTransaction(address(vault), 0, xfer, 0);
        require(vault.balanceOf(address(safe)) == 500e18, "protected token left the Safe");
    }

    /// Finding 2 (both contracts): targets are closed by default, so assets the guards cannot measure by balance
    /// (ERC-1155, LP positions) are only reachable through contracts the owner allowlisted.
    function test_DefaultPolicy_TargetsClosedUntilOwnerAllowlistsThem() public {
        TxFirewallAccount fresh = new TxFirewallAccount();
        fresh.initialize(ownerAddr, attesterAddr, agentSessionKey);
        require(fresh.enforceTargetAllowlist(), "account: target allowlist should be on by default");

        MockERC20 anything = new MockERC20();
        bytes memory data = abi.encodeWithSelector(bytes4(0x70a08231), address(fresh));
        TxFirewallAccount.PostConditions memory pc = _emptyPc(0);
        bytes32 digest = fresh.computeAttestationDigest(address(anything), 0, data, pc);
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(ATTESTER_PK, digest);
        vm.prank(agentSessionKey);
        vm.expectRevert(abi.encodeWithSelector(TxFirewallAccount.TargetNotAllowed.selector, address(anything)));
        fresh.executeBound(address(anything), 0, data, pc, abi.encodePacked(r, s_, v));

        TxFirewallSafeGuard g = new TxFirewallSafeGuard(address(new MockSafe()), ownerAddr, attesterAddr);
        require(g.enforceTargetAllowlist(), "guard: target allowlist should be on by default");
    }

    /// Finding 3: the storage slot must be the documented ERC-7201 slot (it cannot be changed once EOAs delegate).
    function test_StorageSlot_MatchesErc7201Formula() public view {
        bytes32 expected = keccak256(abi.encode(uint256(keccak256("txfirewall.guard.storage.v1")) - 1))
            & ~bytes32(uint256(0xff));
        // `owner` is the first field of the namespaced struct, so it lives exactly at that slot
        require(
            address(uint160(uint256(vm.load(address(account), expected)))) == ownerAddr,
            "storage is not rooted at the ERC-7201 slot"
        );
    }

    /// Finding 4: ownership rotation, admin-call lifecycle, constructor checks.
    function test_Ownership_TwoStepTransferOnGuardAndAccount() public {
        address newOwner = address(0xBEEF01);
        (, TxFirewallSafeGuard guard) = _newGuardedSafe();

        vm.prank(attackerAddr);
        vm.expectRevert(TxFirewallSafeGuard.Unauthorized.selector);
        guard.transferOwnership(attackerAddr);

        vm.prank(ownerAddr);
        guard.transferOwnership(newOwner);
        require(guard.owner() == ownerAddr, "guard ownership moved before acceptance");
        vm.prank(attackerAddr);
        vm.expectRevert(TxFirewallSafeGuard.Unauthorized.selector);
        guard.acceptOwnership();
        vm.prank(newOwner);
        guard.acceptOwnership();
        require(guard.owner() == newOwner && guard.pendingOwner() == address(0), "guard ownership not transferred");
        vm.prank(ownerAddr);
        vm.expectRevert(TxFirewallSafeGuard.Unauthorized.selector);
        guard.setAllowModules(true); // the old owner has no power left

        vm.prank(ownerAddr);
        account.transferOwnership(newOwner);
        require(account.owner() == ownerAddr, "account ownership moved before acceptance");
        vm.prank(agentSessionKey);
        vm.expectRevert(TxFirewallAccount.Unauthorized.selector);
        account.acceptOwnership();
        vm.prank(newOwner);
        account.acceptOwnership();
        require(account.owner() == newOwner && account.pendingOwner() == address(0), "account ownership not transferred");
        vm.prank(ownerAddr);
        vm.expectRevert(TxFirewallAccount.Unauthorized.selector);
        account.setSessionKey(attackerAddr, true);
    }

    function test_SafeGuard_AdminCallAuthorizationExpiresAndCanBeCancelled() public {
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        bytes memory removeGuard = abi.encodeWithSelector(MockSafe.setGuard.selector, address(0));

        // Cancelled authorization
        vm.prank(ownerAddr);
        guard.authorizeOwnerAdminCall(address(safe), 0, keccak256(removeGuard), 0);
        vm.prank(ownerAddr);
        guard.cancelAdminCall();
        vm.expectRevert(TxFirewallSafeGuard.SelfOrGuardCallBlocked.selector);
        safe.execTransaction(address(safe), 0, removeGuard, 0);

        // Expired authorization
        vm.prank(ownerAddr);
        guard.authorizeOwnerAdminCall(address(safe), 0, keccak256(removeGuard), 0);
        vm.warp(block.timestamp + 1 hours + 1);
        vm.expectRevert(TxFirewallSafeGuard.AdminCallAuthorizationExpired.selector);
        safe.execTransaction(address(safe), 0, removeGuard, 0);

        // Fresh authorization, used in time
        vm.prank(ownerAddr);
        guard.authorizeOwnerAdminCall(address(safe), 0, keccak256(removeGuard), 0);
        safe.execTransaction(address(safe), 0, removeGuard, 0);
        require(address(safe.guard()) == address(0), "authorized guard removal did not run");
    }

    function test_SafeGuard_ConstructorRejectsZeroAddresses() public {
        vm.expectRevert(TxFirewallSafeGuard.ZeroAddress.selector);
        new TxFirewallSafeGuard(address(0), ownerAddr, attesterAddr);
        vm.expectRevert(TxFirewallSafeGuard.ZeroAddress.selector);
        new TxFirewallSafeGuard(address(0x5afe), address(0), attesterAddr);
        vm.expectRevert(TxFirewallSafeGuard.ZeroAddress.selector);
        new TxFirewallSafeGuard(address(0x5afe), ownerAddr, address(0));
    }

    /// Finding 4: removing a spend cap must not re-open non-standard functions on that token.
    function test_PolicyToken_StaysRestrictedAfterCapRemoval() public {
        MockWeirdToken weird = new MockWeirdToken();
        weird.mint(address(account), 1_000e18);
        _allowTarget(address(weird));
        vm.startPrank(ownerAddr);
        account.setSpendCap(address(weird), 10e18, 20e18);
        account.setSpendCap(address(weird), 0, 0); // cap removed
        vm.stopPrank();
        require(account.isPolicyToken(address(weird)), "token dropped out of owner policy when its cap was removed");

        bytes memory grant = abi.encodeWithSelector(MockWeirdToken.grantSpender.selector, attackerAddr, type(uint256).max);
        TxFirewallAccount.PostConditions memory pc = _emptyPc(0);
        bytes memory sig = _sign(address(weird), 0, grant, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.TokenFunctionNotAllowed.selector, address(weird), MockWeirdToken.grantSpender.selector
            )
        );
        account.executeBound(address(weird), 0, grant, pc, sig);

        (, TxFirewallSafeGuard guard) = _newGuardedSafe();
        vm.startPrank(ownerAddr);
        guard.setSpendCap(address(weird), 10e18, 20e18);
        guard.setSpendCap(address(weird), 0, 0);
        vm.stopPrank();
        require(guard.isPolicyToken(address(weird)), "guard: token dropped out of owner policy");
        require(!guard.isTokenCallAllowed(address(weird), MockWeirdToken.grantSpender.selector), "guard: function re-opened");
    }

    /// Finding 5: fuzz the rolling 24h accounting. Whatever the sequence of amounts and time gaps, the total a session
    /// key actually spends inside ANY trailing 24h window never exceeds the daily cap, and no single spend exceeds
    /// the per-transaction cap.
    function testFuzz_RollingDailyCapHoldsOverAnyWindow(uint256 seed) public {
        uint256 perTx = 100e6;
        uint256 daily = 300e6;
        vm.prank(ownerAddr);
        account.setSpendCap(address(usdc), perTx, daily);

        uint256[] memory times = new uint256[](48);
        uint256[] memory amounts = new uint256[](48);
        uint256 n;
        uint256 nonce;

        for (uint256 i = 0; i < 48; i++) {
            seed = uint256(keccak256(abi.encode(seed, i)));
            vm.warp(block.timestamp + (seed % 5 hours));
            uint256 amount = 1e6 + ((seed >> 64) % 130e6); // 1 .. 131 USDC, so some attempts exceed the per-tx cap

            bytes memory data = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, amount);
            TxFirewallAccount.PostConditions memory pc = _emptyPc(nonce);
            bytes memory sig = _sign(address(usdc), 0, data, pc);
            vm.prank(agentSessionKey);
            (bool ok,) = address(account).call(
                abi.encodeWithSelector(TxFirewallAccount.executeBound.selector, address(usdc), uint256(0), data, pc, sig)
            );
            if (!ok) continue;

            require(amount <= perTx, "a spend above the per-tx cap went through");
            times[n] = block.timestamp;
            amounts[n] = amount;
            n++;
            nonce++;

            uint256 inWindow;
            for (uint256 j = 0; j < n; j++) {
                if (times[j] + 24 hours > block.timestamp) inWindow += amounts[j];
            }
            require(inWindow <= daily, "more than the daily cap left within a trailing 24h window");
        }

        // Liveness: the cap is not a one-way ratchet. After a quiet 26 hours a normal spend goes through again.
        vm.warp(block.timestamp + 26 hours);
        bytes memory small = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 50e6);
        TxFirewallAccount.PostConditions memory pcSmall = _emptyPc(nonce);
        bytes memory sigSmall = _sign(address(usdc), 0, small, pcSmall);
        vm.prank(agentSessionKey);
        account.executeBound(address(usdc), 0, small, pcSmall, sigSmall);
    }

    /// Same property for the Safe guard, which has its own rolling-window code: no trailing 24h window ever lets
    /// more than the daily cap leave the Safe, and no single transaction exceeds the per-tx cap.
    function testFuzz_SafeGuard_RollingDailyCapHoldsOverAnyWindow(uint256 seed) public {
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        usdc.mint(address(safe), 100_000e6);
        uint256 perTx = 100e6;
        uint256 daily = 300e6;
        vm.prank(ownerAddr);
        guard.setSpendCap(address(usdc), perTx, daily);

        uint256[] memory times = new uint256[](32);
        uint256[] memory amounts = new uint256[](32);
        uint256 n;

        for (uint256 i = 0; i < 32; i++) {
            seed = uint256(keccak256(abi.encode(seed, i)));
            vm.warp(block.timestamp + (seed % 5 hours));
            uint256 amount = 1e6 + ((seed >> 64) % 130e6);

            bytes memory xfer = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, amount);
            _armUsdc(guard, xfer, _usdcLossPc(guard.attestNonce(), amount));
            uint256 before = usdc.balanceOf(address(safe));
            (bool ok,) = address(safe).call(
                abi.encodeWithSelector(MockSafe.execTransaction.selector, address(usdc), uint256(0), xfer, uint8(0))
            );
            if (!ok) {
                require(usdc.balanceOf(address(safe)) == before, "a refused transaction still moved funds");
                continue;
            }

            require(amount <= perTx, "a spend above the per-tx cap went through");
            times[n] = block.timestamp;
            amounts[n] = amount;
            n++;

            uint256 inWindow;
            for (uint256 j = 0; j < n; j++) {
                if (times[j] + 24 hours > block.timestamp) inWindow += amounts[j];
            }
            require(inWindow <= daily, "more than the daily cap left within a trailing 24h window");
        }

        // Liveness: after a quiet 26 hours a normal spend goes through again
        vm.warp(block.timestamp + 26 hours);
        bytes memory small = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 50e6);
        _armUsdc(guard, small, _usdcLossPc(guard.attestNonce(), 50e6));
        safe.execTransaction(address(usdc), 0, small, 0);
    }

    // =====================================================================================
    // Regression tests for second audit findings (protected approvals, uncapped direct transfer, bounds, init)
    // =====================================================================================

    /// Protected tokens cannot receive non-zero approvals (direct approve, increaseAllowance, or Permit2.approve)
    /// even to an owner-allowlisted spender, while zero-amount revocations stay permitted.
    function test_ProtectedToken_ApprovalsBlockedEvenForAllowlistedSpender() public {
        address router = address(0xA11ced);
        address permit2 = address(0x000000000022D473030F116dDEE9F6B43aC78BA3);
        vm.startPrank(ownerAddr);
        account.setSpenderAllowed(router, true);
        account.setTargetAllowed(permit2, true);
        vm.stopPrank();

        TxFirewallAccount.PostConditions memory pc = _emptyPc(0);

        // 1. Direct approve(router, max) on protected untouchedVaultToken -> reverts
        bytes memory directApprove = abi.encodeWithSelector(MockERC20.approve.selector, router, type(uint256).max);
        bytes memory sig1 = _sign(address(untouchedVaultToken), 0, directApprove, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.ProtectedTokenApprovalForbidden.selector, address(untouchedVaultToken), router
            )
        );
        account.executeBound(address(untouchedVaultToken), 0, directApprove, pc, sig1);

        // 2. Permit2.approve(untouchedVaultToken, router, 1, 0) -> reverts even though Permit2 is allowlisted
        bytes memory p2Approve =
            abi.encodeWithSelector(bytes4(0x87517c45), address(untouchedVaultToken), router, uint160(1), uint48(0));
        bytes memory sig2 = _sign(permit2, 0, p2Approve, pc);
        vm.prank(agentSessionKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallAccount.ProtectedTokenApprovalForbidden.selector, address(untouchedVaultToken), router
            )
        );
        account.executeBound(permit2, 0, p2Approve, pc, sig2);

        // 3. Zero-amount revocation approve(router, 0) on protected token is still allowed
        bytes memory revoke = abi.encodeWithSelector(MockERC20.approve.selector, router, uint256(0));
        bytes memory sigRev = _sign(address(untouchedVaultToken), 0, revoke, pc);
        vm.prank(agentSessionKey);
        account.executeBound(address(untouchedVaultToken), 0, revoke, pc, sigRev);
    }

    function test_SafeGuard_ProtectedToken_ApprovalsBlockedEvenForAllowlistedSpender() public {
        address router = address(0xA11ced);
        address permit2 = address(0x000000000022D473030F116dDEE9F6B43aC78BA3);
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        address[] memory prot = new address[](1);
        prot[0] = address(untouchedVaultToken);
        vm.startPrank(ownerAddr);
        guard.setProtectedTokens(prot);
        guard.setTargetAllowed(address(untouchedVaultToken), true);
        guard.setTargetAllowed(permit2, true);
        guard.setSpenderAllowed(router, true);
        vm.stopPrank();

        bytes memory directApprove = abi.encodeWithSelector(MockERC20.approve.selector, router, type(uint256).max);
        TxFirewallSafeGuard.SafePostConditions memory spc = _safePc(0);
        bytes memory gSig1 = _signSafe(guard, address(untouchedVaultToken), 0, directApprove, 0, spc);
        guard.armAttestation(address(untouchedVaultToken), 0, keccak256(directApprove), 0, spc, gSig1);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallSafeGuard.ProtectedTokenApprovalForbidden.selector, address(untouchedVaultToken), router
            )
        );
        safe.execTransaction(address(untouchedVaultToken), 0, directApprove, 0);

        bytes memory p2Approve =
            abi.encodeWithSelector(bytes4(0x87517c45), address(untouchedVaultToken), router, uint160(1), uint48(0));
        spc = _safePc(1);
        bytes memory gSig2 = _signSafe(guard, permit2, 0, p2Approve, 0, spc);
        guard.armAttestation(permit2, 0, keccak256(p2Approve), 0, spc, gSig2);
        vm.expectRevert(
            abi.encodeWithSelector(
                TxFirewallSafeGuard.ProtectedTokenApprovalForbidden.selector, address(untouchedVaultToken), router
            )
        );
        safe.execTransaction(permit2, 0, p2Approve, 0);
    }

    /// Even if a compromised attester omits an uncapped token from `pc.balances`, a direct `transfer` / `transferFrom`
    /// on that token still reverts with UncappedOutflow on BOTH TxFirewallAccount and TxFirewallSafeGuard.
    function test_UncappedDirectTransfer_BlockedEvenWhenOmittedFromBalanceRules() public {
        MockERC20 uncapped = new MockERC20();
        uncapped.mint(address(account), 1_000e18);
        _allowTarget(address(uncapped));

        bytes memory xfer = abi.encodeWithSelector(MockERC20.transfer.selector, attackerAddr, 25e18);
        TxFirewallAccount.PostConditions memory emptyPc = _emptyPc(0); // attester omitted `uncapped`!
        bytes memory sig = _sign(address(uncapped), 0, xfer, emptyPc);

        vm.prank(agentSessionKey);
        vm.expectRevert(abi.encodeWithSelector(TxFirewallAccount.UncappedOutflow.selector, address(uncapped), uint256(25e18)));
        account.executeBound(address(uncapped), 0, xfer, emptyPc, sig);
        require(uncapped.balanceOf(address(account)) == 1_000e18, "account uncapped token drained");

        // Same on TxFirewallSafeGuard
        (MockSafe safe, TxFirewallSafeGuard guard) = _newGuardedSafe();
        uncapped.mint(address(safe), 1_000e18);
        vm.prank(ownerAddr);
        guard.setTargetAllowed(address(uncapped), true);

        TxFirewallSafeGuard.SafePostConditions memory sEmpty = _safePc(0);
        bytes memory sSig = _signSafe(guard, address(uncapped), 0, xfer, 0, sEmpty);
        guard.armAttestation(address(uncapped), 0, keccak256(xfer), 0, sEmpty, sSig);
        vm.expectRevert(
            abi.encodeWithSelector(TxFirewallSafeGuard.UncappedOutflow.selector, address(uncapped), uint256(25e18))
        );
        safe.execTransaction(address(uncapped), 0, xfer, 0);
        require(uncapped.balanceOf(address(safe)) == 1_000e18, "Safe uncapped token drained");
    }

    /// Standalone TxFirewallAccount rejects address(0) owner; SafeGuard bounds cappedTokens length.
    function test_StandaloneInitializeRejectsZeroOwner_AndSafeGuardCapsTokenCount() public {
        TxFirewallAccount standalone = new TxFirewallAccount();
        vm.expectRevert(TxFirewallAccount.ZeroAddress.selector);
        standalone.initialize(address(0), attesterAddr, agentSessionKey);

        (, TxFirewallSafeGuard guard) = _newGuardedSafe();
        vm.startPrank(ownerAddr);
        for (uint256 i = 1; i <= 64; i++) {
            guard.setSpendCap(address(uint160(0x1000 + i)), 1, 2);
        }
        vm.expectRevert(TxFirewallSafeGuard.TooManyRules.selector);
        guard.setSpendCap(address(uint160(0x2000)), 1, 2);
        vm.stopPrank();
    }
}
