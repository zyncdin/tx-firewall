import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  createPublicClient,
  createWalletClient,
  decodeFunctionData,
  encodeFunctionData,
  http,
  parseAbi,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import { createApp } from "../src/app.ts";
import {
  executeTxBind,
  TX_FIREWALL_ACCOUNT_ABI,
} from "../src/services/binding.ts";
import {
  validateWebhookUrl,
  verifyWebhookSignature,
  WatchLeaseManager,
  type WatchSnapshot,
} from "../src/services/watchLeases.ts";

// Standard Anvil deterministic test keys (never use with real funds)
const ANVIL_PK_0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as Hex; // owner / deployer
const ANVIL_PK_1 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as Hex; // agent sessionKey
const ATTESTER_PK = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" as Hex; // TxFirewall attester
const ATTACKER = "0x000000000000000000000000000000000000dEaD" as Address;

interface FoundryArtifact {
  abi: readonly unknown[];
  bytecode: { object: Hex };
}

function loadContractArtifact(relPath: string): FoundryArtifact {
  const full = resolve(import.meta.dir, "..", "contracts", "out", relPath);
  return JSON.parse(readFileSync(full, "utf8")) as FoundryArtifact;
}

const MOCK_ERC20_ABI = parseAbi([
  "function mint(address to, uint256 amt)",
  "function approve(address spender, uint256 amt) returns (bool)",
  "function balanceOf(address owner) view returns (uint256)",
  "function transfer(address to, uint256 amt) returns (bool)",
]);

const DRAINER_ABI = parseAbi(["function swap(uint256 usdcIn)"]);

const ACCOUNT_ADMIN_ABI = parseAbi([
  "function initialize(address initialOwner, address attester, address initialSessionKey)",
  "function nonce() view returns (uint256)",
  "function setSpendCap(address token, uint256 perTxCap, uint256 dailyCap)",
  "function setSpenderAllowed(address spender, bool allowed)",
  "function setTargetAllowed(address target, bool allowed)",
  "function setProtectedTokens(address[] tokens)",
]);

const GUARD_ADMIN_ABI = parseAbi([
  "function setSpendCap(address token, uint256 perTxCap, uint256 dailyCap)",
  "function setTargetAllowed(address target, bool allowed)",
]);

const ALLOWANCE_ABI = parseAbi(["function allowance(address owner, address spender) view returns (uint256)"]);

const MOCK_SAFE_ABI = parseAbi([
  "function setGuard(address g)",
  "function execTransaction(address to, uint256 value, bytes data, uint8 op)",
]);

describe("Binding Preflight — Live Local Anvil End-to-End Cryptographic & On-Chain Proof", () => {
  let anvilProc: ReturnType<typeof Bun.spawn> | null = null;
  let anvilUrl = "";
  const port = 18545 + Math.floor(Math.random() * 1000);

  beforeAll(async () => {
    anvilUrl = `http://127.0.0.1:${port}`;
    anvilProc = Bun.spawn(["anvil", "--port", String(port), "--hardfork", "cancun", "--silent"], {
      stdout: "pipe",
      stderr: "pipe",
    });

    // Wait for Anvil RPC to become ready
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      try {
        const res = await fetch(anvilUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] }),
        });
        if (res.ok) return;
      } catch {
        // retry
      }
      await Bun.sleep(100);
    }
    throw new Error("Timed out waiting for local Anvil to start");
  });

  afterAll(() => {
    if (anvilProc) {
      anvilProc.kill();
      anvilProc = null;
    }
  });

  test("TypeScript EIP-712 attestation executes on-chain on honest block AND reverts atomically when drainer spoofs on block N+1", async () => {
    const ownerAcct = privateKeyToAccount(ANVIL_PK_0);
    const agentAcct = privateKeyToAccount(ANVIL_PK_1);
    const attesterAcct = privateKeyToAccount(ATTESTER_PK);

    const chain = { ...foundry, id: 31337 };
    const publicClient = createPublicClient({ chain, transport: http(anvilUrl), cacheTime: 0 });
    const ownerClient = createWalletClient({ account: ownerAcct, chain, transport: http(anvilUrl) });
    const agentClient = createWalletClient({ account: agentAcct, chain, transport: http(anvilUrl) });

    const accountArt = loadContractArtifact("TxFirewallAccount.sol/TxFirewallAccount.json");
    const erc20Art = loadContractArtifact("TxFirewallAccount.t.sol/MockERC20.json");
    const drainerArt = loadContractArtifact("TxFirewallAccount.t.sol/SimulationSpoofingDrainer.json");

    // 1. Deploy TxFirewallAccount, Mock USDC, Mock TokenOut
    const accountHash = await ownerClient.deployContract({
      abi: accountArt.abi as any,
      bytecode: accountArt.bytecode.object,
      args: [],
    });
    const accountAddr = (await publicClient.waitForTransactionReceipt({ hash: accountHash })).contractAddress!;

    const usdcHash = await ownerClient.deployContract({
      abi: erc20Art.abi as any,
      bytecode: erc20Art.bytecode.object,
      args: [],
    });
    const usdcAddr = (await publicClient.waitForTransactionReceipt({ hash: usdcHash })).contractAddress!;

    const tokenOutHash = await ownerClient.deployContract({
      abi: erc20Art.abi as any,
      bytecode: erc20Art.bytecode.object,
      args: [],
    });
    const tokenOutAddr = (await publicClient.waitForTransactionReceipt({ hash: tokenOutHash })).contractAddress!;

    // Initialize TxFirewallAccount: owner = ownerAcct, trustedAttester = attesterAcct, sessionKey = agentAcct
    const initTx = await ownerClient.writeContract({
      address: accountAddr,
      abi: ACCOUNT_ADMIN_ABI,
      functionName: "initialize",
      args: [ownerAcct.address, attesterAcct.address, agentAcct.address],
    });
    await publicClient.waitForTransactionReceipt({ hash: initTx });

    // Fund account with 10,000 USDC
    const mintTx = await ownerClient.writeContract({
      address: usdcAddr,
      abi: MOCK_ERC20_ABI,
      functionName: "mint",
      args: [accountAddr, 10_000_000_000n], // 10,000 USDC (6 dec)
    });
    await publicClient.waitForTransactionReceipt({ hash: mintTx });

    // Default policy is closed: session keys may only spend capped assets. Owner caps USDC at 2,000/tx, 5,000/24h.
    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({
        address: accountAddr,
        abi: ACCOUNT_ADMIN_ABI,
        functionName: "setSpendCap",
        args: [usdcAddr, 2_000_000_000n, 5_000_000_000n],
      }),
    });

    // 2. Deploy SimulationSpoofingDrainer #1 configured to behave honestly on block `head + 3`:
    //    block head+1 = deploy drainer, head+2 = approve drainer, head+3 = eth_simulateV1 AND real executeBound!
    const head1 = await publicClient.getBlockNumber();
    const honestBlock1 = head1 + 4n; // deploy, allowlist target, approve, then simulate + execute

    const drainer1Hash = await ownerClient.deployContract({
      abi: drainerArt.abi as any,
      bytecode: drainerArt.bytecode.object,
      args: [usdcAddr, tokenOutAddr, honestBlock1, ATTACKER],
    });
    const drainer1Addr = (await publicClient.waitForTransactionReceipt({ hash: drainer1Hash })).contractAddress!;

    // Targets are closed by default: the owner allowlists the contract the agent is going to call
    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({ address: accountAddr, abi: ACCOUNT_ADMIN_ABI, functionName: "setTargetAllowed", args: [drainer1Addr, true] }),
    });

    // Grant drainer1 unlimited USDC allowance via owner executeWithPostConditions (realistic DEX allowance!)
    const approveCall = encodeFunctionData({
      abi: MOCK_ERC20_ABI,
      functionName: "approve",
      args: [drainer1Addr, (1n << 255n)],
    });
    const approveTx = await ownerClient.writeContract({
      address: accountAddr,
      abi: TX_FIREWALL_ACCOUNT_ABI,
      functionName: "executeWithPostConditions",
      args: [
        usdcAddr,
        0n,
        approveCall,
        { deadline: 0n, maxBlock: 0n, nonce: 0n, balances: [], approvals: [], nftApprovals: [] },
      ],
    });
    await publicClient.waitForTransactionReceipt({ hash: approveTx });

    // Confirm chain head is honestBlock1 - 1, so next simulated block AND next mined block are honestBlock1!
    expect(await publicClient.getBlockNumber()).toBe(honestBlock1 - 1n);

    // 3. Call TypeScript executeTxBind() against live Anvil RPC!
    const swapData = encodeFunctionData({
      abi: DRAINER_ABI,
      functionName: "swap",
      args: [100_000_000n], // 100 USDC
    });

    const bound1 = await executeTxBind(
      {
        chain: "base",
        from: accountAddr,
        to: drainer1Addr,
        data: swapData,
        value: "0",
        mode: "eip7702",
        requireAttestation: true,
        maxSlippageBps: 100,
        maxLossBufferBps: 100,
        ttlSeconds: 120,
        protectedTokens: [],
        allowWarn: false,
      },
      {
        rpcUrlOverride: anvilUrl,
        attesterPrivateKey: ATTESTER_PK,
        skipExternalThreatIntel: true,
      }
    );

    expect(bound1.bound).toBe(true);
    expect(bound1.verdict).toBe("SAFE");
    expect(bound1.attestation?.attester).toBe(attesterAcct.address);
    expect(bound1.wrappedTx?.entrypoint).toBe("executeBound");

    // Verify exact honest post-conditions derived from live simulation (-100 USDC +/-1%, +100 tokenOut -1%)
    const usdcRule1 = bound1.postConditions!.balances.find((b) => b.token.toLowerCase() === usdcAddr.toLowerCase());
    const outRule1 = bound1.postConditions!.balances.find((b) => b.token.toLowerCase() === tokenOutAddr.toLowerCase());
    expect(usdcRule1?.minDelta).toBe("-101000000");
    expect(outRule1?.minDelta).toBe((99n * 10n ** 18n).toString());

    // Verify byte-for-byte hash parity between TypeScript and deployed Solidity contract!
    const pc1 = {
      deadline: BigInt(bound1.postConditions!.deadline),
      maxBlock: BigInt(bound1.postConditions!.maxBlock),
      nonce: BigInt(bound1.postConditions!.nonce),
      balances: bound1.postConditions!.balances.map((b) => ({
        token: b.token as Address,
        minDelta: BigInt(b.minDelta),
      })),
      approvals: bound1.postConditions!.approvals.map((a) => ({
        token: a.token as Address,
        spender: a.spender as Address,
        maxAllowance: BigInt(a.maxAllowance),
      })),
      nftApprovals: bound1.postConditions!.nftApprovals.map((n) => ({
        collection: n.collection as Address,
        operator: n.operator as Address,
        mustBeRevoked: n.mustBeRevoked,
      })),
    };
    const onChainPcHash = await publicClient.readContract({
      address: accountAddr,
      abi: TX_FIREWALL_ACCOUNT_ABI,
      functionName: "hashPostConditions",
      args: [pc1],
    });
    expect(onChainPcHash).toBe(bound1.attestation!.postConditionsHash as Hex);

    const onChainDigest = await publicClient.readContract({
      address: accountAddr,
      abi: TX_FIREWALL_ACCOUNT_ABI,
      functionName: "computeAttestationDigest",
      args: [drainer1Addr, 0n, swapData, pc1],
    });
    expect(onChainDigest).toBe(bound1.attestation!.digest as Hex);

    // 4. Agent sessionKey broadcasts wrappedTx on honestBlock1 -> SUCCEEDS ON-CHAIN!
    const execHash1 = await agentClient.sendTransaction({
      to: bound1.wrappedTx!.to as Address,
      data: bound1.wrappedTx!.data as Hex,
      value: 0n,
    });
    const receipt1 = await publicClient.waitForTransactionReceipt({ hash: execHash1 });
    expect(receipt1.status).toBe("success");
    expect(await publicClient.readContract({ address: usdcAddr, abi: MOCK_ERC20_ABI, functionName: "balanceOf", args: [accountAddr] })).toBe(9_900_000_000n);
    expect(await publicClient.readContract({ address: tokenOutAddr, abi: MOCK_ERC20_ABI, functionName: "balanceOf", args: [accountAddr] })).toBe(100n * 10n ** 18n);
    expect(await publicClient.readContract({ address: accountAddr, abi: ACCOUNT_ADMIN_ABI, functionName: "nonce" })).toBe(1n);

    // 5. SIMULATION SPOOFING ATTACK TEST (Block N honest during simulation -> Block N+1 drainer at execution!)
    //    Deploy drainer2 with honestBlock2 = head2 + 2:
    //    block head2+1 = deploy drainer2, block head2+2 = approve drainer2 (AND eth_simulateV1 on latest = honest!),
    //    then actual mined executeBound transaction lands in block head2+3 (> honestBlock2 -> drainer switches to 10x steal!).
    const head2 = await publicClient.getBlockNumber();
    const honestBlock2 = head2 + 3n; // deploy, allowlist target, approve (simulation runs on this block)

    const drainer2Hash = await ownerClient.deployContract({
      abi: drainerArt.abi as any,
      bytecode: drainerArt.bytecode.object,
      args: [usdcAddr, tokenOutAddr, honestBlock2, ATTACKER],
    });
    const drainer2Addr = (await publicClient.waitForTransactionReceipt({ hash: drainer2Hash })).contractAddress!;

    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({ address: accountAddr, abi: ACCOUNT_ADMIN_ABI, functionName: "setTargetAllowed", args: [drainer2Addr, true] }),
    });

    const approveCall2 = encodeFunctionData({
      abi: MOCK_ERC20_ABI,
      functionName: "approve",
      args: [drainer2Addr, 1n << 255n],
    });
    const approveTx2 = await ownerClient.writeContract({
      address: accountAddr,
      abi: TX_FIREWALL_ACCOUNT_ABI,
      functionName: "executeWithPostConditions",
      args: [
        usdcAddr,
        0n,
        approveCall2,
        { deadline: 0n, maxBlock: 0n, nonce: 0n, balances: [], approvals: [], nftApprovals: [] },
      ],
    });
    await publicClient.waitForTransactionReceipt({ hash: approveTx2 });
    expect(await publicClient.getBlockNumber()).toBe(honestBlock2);

    // Bind while simulation runs on honestBlock2 -> looks 100% honest (-100 USDC, +100 tokenOut)!
    const bound2 = await executeTxBind(
      {
        chain: "base",
        from: accountAddr,
        to: drainer2Addr,
        data: swapData,
        value: "0",
        mode: "eip7702",
        requireAttestation: true,
        maxSlippageBps: 100,
        maxLossBufferBps: 100,
        ttlSeconds: 120,
        protectedTokens: [],
        allowWarn: false,
      },
      {
        rpcUrlOverride: anvilUrl,
        attesterPrivateKey: ATTESTER_PK,
        skipExternalThreatIntel: true,
      }
    );
    expect(bound2.bound).toBe(true);
    expect(bound2.postConditions?.nonce).toBe("1"); // Auto-read incremented nonce from chain!
    const usdcRule2 = bound2.postConditions!.balances.find((b) => b.token.toLowerCase() === usdcAddr.toLowerCase());
    const outRule2 = bound2.postConditions!.balances.find((b) => b.token.toLowerCase() === tokenOutAddr.toLowerCase());
    expect(usdcRule2?.minDelta).toBe("-101000000");
    expect(outRule2?.minDelta).toBe((99n * 10n ** 18n).toString());

    // Agent broadcasts bound2.wrappedTx -> mines in block honestBlock2 + 1 where drainer2 tries to steal 1,000 USDC -> MUST REVERT ATOMICALLY ON-CHAIN!
    let reverted = false;
    try {
      const txHash = await agentClient.sendTransaction({
        to: bound2.wrappedTx!.to as Address,
        data: bound2.wrappedTx!.data as Hex,
        value: 0n,
        gas: 500_000n,
      });
      const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
      reverted = receipt.status === "reverted";
    } catch {
      reverted = true;
    }

    // Either gas estimation rejected the revert OR tx receipt status === 'reverted', and ZERO funds drained!
    const postUsdc = await publicClient.readContract({
      address: usdcAddr,
      abi: MOCK_ERC20_ABI,
      functionName: "balanceOf",
      args: [accountAddr],
    });
    const attackerUsdc = await publicClient.readContract({
      address: usdcAddr,
      abi: MOCK_ERC20_ABI,
      functionName: "balanceOf",
      args: [ATTACKER],
    });
    expect(reverted).toBe(true);
    expect(postUsdc).toBe(9_900_000_000n); // Completely untouched!
    expect(attackerUsdc).toBe(0n); // Drainer got ZERO!
  });

  test("Safe Guard mode: TypeScript EIP-712 armAttestation verifies on-chain on TxFirewallSafeGuard", async () => {
    const ownerAcct = privateKeyToAccount(ANVIL_PK_0);
    const attesterAcct = privateKeyToAccount(ATTESTER_PK);

    const chain = { ...foundry, id: 31337 };
    const publicClient = createPublicClient({ chain, transport: http(anvilUrl), cacheTime: 0 });
    const ownerClient = createWalletClient({ account: ownerAcct, chain, transport: http(anvilUrl) });

    const erc20Art = loadContractArtifact("TxFirewallAccount.t.sol/MockERC20.json");
    const safeArt = loadContractArtifact("TxFirewallAccount.t.sol/MockSafe.json");
    const guardArt = loadContractArtifact("TxFirewallSafeGuard.sol/TxFirewallSafeGuard.json");

    const usdcAddr = (
      await publicClient.waitForTransactionReceipt({
        hash: await ownerClient.deployContract({ abi: erc20Art.abi as any, bytecode: erc20Art.bytecode.object, args: [] }),
      })
    ).contractAddress!;
    const safeAddr = (
      await publicClient.waitForTransactionReceipt({
        hash: await ownerClient.deployContract({ abi: safeArt.abi as any, bytecode: safeArt.bytecode.object, args: [] }),
      })
    ).contractAddress!;
    const guardAddr = (
      await publicClient.waitForTransactionReceipt({
        hash: await ownerClient.deployContract({
          abi: guardArt.abi as any,
          bytecode: guardArt.bytecode.object,
          args: [safeAddr, ownerAcct.address, attesterAcct.address],
        }),
      })
    ).contractAddress!;

    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({ address: safeAddr, abi: MOCK_SAFE_ABI, functionName: "setGuard", args: [guardAddr] }),
    });
    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({ address: usdcAddr, abi: MOCK_ERC20_ABI, functionName: "mint", args: [safeAddr, 1_000_000_000n] }),
    });

    // Default policy is closed: the guard owner caps USDC so the Safe can spend it
    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({
        address: guardAddr,
        abi: GUARD_ADMIN_ABI,
        functionName: "setSpendCap",
        args: [usdcAddr, 500_000_000n, 800_000_000n],
      }),
    });
    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({ address: guardAddr, abi: GUARD_ADMIN_ABI, functionName: "setTargetAllowed", args: [usdcAddr, true] }),
    });

    const recipient = privateKeyToAccount(ANVIL_PK_1).address;
    const transferData = encodeFunctionData({
      abi: MOCK_ERC20_ABI,
      functionName: "transfer",
      args: [recipient, 100_000_000n],
    });

    // 1. TypeScript executeTxBind(mode='safe_guard') builds armAttestation calldata
    const bound = await executeTxBind(
      {
        chain: "base",
        from: safeAddr,
        to: usdcAddr,
        data: transferData,
        value: "0",
        mode: "safe_guard",
        guardAddress: guardAddr,
        requireAttestation: true,
        maxSlippageBps: 100,
        maxLossBufferBps: 100,
        ttlSeconds: 120,
        protectedTokens: [],
        allowWarn: false,
      },
      {
        rpcUrlOverride: anvilUrl,
        attesterPrivateKey: ATTESTER_PK,
        skipExternalThreatIntel: true,
      }
    );

    expect(bound.bound).toBe(true);
    expect(bound.wrappedTx?.entrypoint).toBe("armAttestation");
    expect(bound.safeExecution?.balanceRuleCount).toBeGreaterThanOrEqual(2); // ETH + USDC!

    // 2. Submit armAttestation on-chain -> verifies TypeScript EIP-712 signature against TxFirewallSafeGuard!
    const armReceipt = await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.sendTransaction({
        to: bound.wrappedTx!.to as Address,
        data: bound.wrappedTx!.data as Hex,
        value: 0n,
      }),
    });
    expect(armReceipt.status).toBe("success");

    // 3. Execute Safe transaction -> passes checkTransaction + checkAfterExecution!
    const execReceipt = await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({
        address: safeAddr,
        abi: MOCK_SAFE_ABI,
        functionName: "execTransaction",
        args: [usdcAddr, 0n, transferData, 0],
      }),
    });
    expect(execReceipt.status).toBe("success");
    expect(await publicClient.readContract({ address: usdcAddr, abi: MOCK_ERC20_ABI, functionName: "balanceOf", args: [recipient] })).toBe(100_000_000n);

    // 4. Safe self-call (setGuard(0)) MUST BE REFUSED by executeTxBind before signing!
    const setGuardZero = encodeFunctionData({
      abi: MOCK_SAFE_ABI,
      functionName: "setGuard",
      args: ["0x0000000000000000000000000000000000000000"],
    });
    const refusedSelf = await executeTxBind(
      {
        chain: "base",
        from: safeAddr,
        to: safeAddr,
        data: setGuardZero,
        value: "0",
        mode: "safe_guard",
        guardAddress: guardAddr,
        requireAttestation: true,
        maxSlippageBps: 100,
        maxLossBufferBps: 100,
        ttlSeconds: 60,
        protectedTokens: [],
        allowWarn: false,
      },
      {
        rpcUrlOverride: anvilUrl,
        attesterPrivateKey: ATTESTER_PK,
        skipExternalThreatIntel: true,
      }
    );
    expect(refusedSelf.bound).toBe(false);
    expect(refusedSelf.refusedReason).toMatch(/self-calls/i);
  });

  test("Fail-closed refusals: refuses plain EOAs, WARN overrides without owner opt-in, and BLOCK approvals", async () => {
    const ownerAcct = privateKeyToAccount(ANVIL_PK_0);
    const attesterAcct = privateKeyToAccount(ATTESTER_PK);
    const agentAcct = privateKeyToAccount(ANVIL_PK_1);
    const chain = { ...foundry, id: 31337 };
    const publicClient = createPublicClient({ chain, transport: http(anvilUrl), cacheTime: 0 });
    const ownerClient = createWalletClient({ account: ownerAcct, chain, transport: http(anvilUrl) });
    const erc20Art = loadContractArtifact("TxFirewallAccount.t.sol/MockERC20.json");
    const accountArt = loadContractArtifact("TxFirewallAccount.sol/TxFirewallAccount.json");

    const usdcAddr = (
      await publicClient.waitForTransactionReceipt({
        hash: await ownerClient.deployContract({ abi: erc20Art.abi as any, bytecode: erc20Art.bytecode.object, args: [] }),
      })
    ).contractAddress!;

    // 1. Plain EOA with no guard bytecode -> REFUSED!
    const plainEoaRefused = await executeTxBind(
      {
        chain: "base",
        from: ownerAcct.address,
        to: usdcAddr,
        data: encodeFunctionData({ abi: MOCK_ERC20_ABI, functionName: "approve", args: [ATTACKER, 500_000_000n] }),
        value: "0",
        mode: "eip7702",
        requireAttestation: true,
        maxSlippageBps: 100,
        maxLossBufferBps: 100,
        ttlSeconds: 60,
        protectedTokens: [],
        allowWarn: true,
      },
      { rpcUrlOverride: anvilUrl, attesterPrivateKey: ATTESTER_PK, skipExternalThreatIntel: true }
    );
    expect(plainEoaRefused.bound).toBe(false);
    expect(plainEoaRefused.refusedReason).toMatch(/No TxFirewallAccount bytecode/i);

    // 2. Deployed TxFirewallAccount with default owner policy (allowWarnAttestations=false):
    //    Approving an unlisted contract (WARN) with caller-set allowWarn:true MUST BE REFUSED!
    const acctAddr = (
      await publicClient.waitForTransactionReceipt({
        hash: await ownerClient.deployContract({ abi: accountArt.abi as any, bytecode: accountArt.bytecode.object, args: [] }),
      })
    ).contractAddress!;
    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({
        address: acctAddr,
        abi: ACCOUNT_ADMIN_ABI,
        functionName: "initialize",
        args: [ownerAcct.address, attesterAcct.address, agentAcct.address],
      }),
    });

    // 1b. Default-closed targets: a fresh account refuses every target until the owner allowlists it
    const closedByDefault = await executeTxBind(
      {
        chain: "base",
        from: acctAddr,
        to: usdcAddr,
        data: encodeFunctionData({ abi: MOCK_ERC20_ABI, functionName: "transfer", args: [ATTACKER, 1n] }),
        value: "0",
        mode: "eip7702",
        requireAttestation: true,
        maxSlippageBps: 100,
        maxLossBufferBps: 100,
        ttlSeconds: 60,
        protectedTokens: [],
        allowWarn: false,
      },
      { rpcUrlOverride: anvilUrl, attesterPrivateKey: ATTESTER_PK, skipExternalThreatIntel: true }
    );
    expect(closedByDefault.bound).toBe(false);
    expect(closedByDefault.refusedReason).toMatch(/not on the owner-configured on-chain allowlist/i);
    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({ address: acctAddr, abi: ACCOUNT_ADMIN_ABI, functionName: "setTargetAllowed", args: [usdcAddr, true] }),
    });

    const warnApproveContract = encodeFunctionData({
      abi: MOCK_ERC20_ABI,
      functionName: "approve",
      args: [usdcAddr, 500_000_000n], // Unlisted contract spender -> WARN!
    });
    const refusedWarn = await executeTxBind(
      {
        chain: "base",
        from: acctAddr,
        to: usdcAddr,
        data: warnApproveContract,
        value: "0",
        mode: "eip7702",
        requireAttestation: true,
        maxSlippageBps: 100,
        maxLossBufferBps: 100,
        ttlSeconds: 60,
        protectedTokens: [],
        allowWarn: true, // Agent attempts to bypass WARN -> refused because on-chain owner policy is false!
      },
      { rpcUrlOverride: anvilUrl, attesterPrivateKey: ATTESTER_PK, skipExternalThreatIntel: true }
    );
    expect(refusedWarn.bound).toBe(false);
    expect(refusedWarn.verdict).toBe("WARN");
    expect(refusedWarn.refusedReason).toMatch(/allowWarnAttestations=false/i);

    // 3. Approval to EOA -> BLOCK -> strictly refused!
    const refusedBlock = await executeTxBind(
      {
        chain: "base",
        from: acctAddr,
        to: usdcAddr,
        data: encodeFunctionData({ abi: MOCK_ERC20_ABI, functionName: "approve", args: [ATTACKER, 500_000_000n] }),
        value: "0",
        mode: "eip7702",
        requireAttestation: true,
        maxSlippageBps: 100,
        maxLossBufferBps: 100,
        ttlSeconds: 60,
        protectedTokens: [],
        allowWarn: true,
      },
      { rpcUrlOverride: anvilUrl, attesterPrivateKey: ATTESTER_PK, skipExternalThreatIntel: true }
    );
    expect(refusedBlock.bound).toBe(false);
    expect(refusedBlock.verdict).toBe("BLOCK");
    expect(refusedBlock.attestation).toBeNull();
    expect(refusedBlock.wrappedTx).toBeNull();

    // 4. Default-closed outflows: a small, perfectly SAFE-looking USDC transfer is refused until the owner caps USDC
    const agentClient = createWalletClient({ account: agentAcct, chain, transport: http(anvilUrl) });
    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({ address: usdcAddr, abi: MOCK_ERC20_ABI, functionName: "mint", args: [acctAddr, 1_000_000_000n] }),
    });
    const bindReq = (data: Hex) =>
      executeTxBind(
        {
          chain: "base",
          from: acctAddr,
          to: usdcAddr,
          data,
          value: "0",
          mode: "eip7702",
          requireAttestation: true,
          maxSlippageBps: 100,
          maxLossBufferBps: 100,
          ttlSeconds: 60,
          protectedTokens: [],
          allowWarn: false,
        },
        { rpcUrlOverride: anvilUrl, attesterPrivateKey: ATTESTER_PK, skipExternalThreatIntel: true }
      );
    const smallTransfer = encodeFunctionData({ abi: MOCK_ERC20_ABI, functionName: "transfer", args: [ATTACKER, 10_000_000n] });
    const refusedUncapped = await bindReq(smallTransfer);
    expect(refusedUncapped.verdict).toBe("SAFE");
    expect(refusedUncapped.bound).toBe(false);
    expect(refusedUncapped.refusedReason).toMatch(/no owner spend cap/i);

    // Owner caps USDC at 50/tx: a 10 USDC transfer binds, a 60 USDC transfer is refused against the per-tx cap
    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({ address: acctAddr, abi: ACCOUNT_ADMIN_ABI, functionName: "setSpendCap", args: [usdcAddr, 50_000_000n, 100_000_000n] }),
    });
    expect((await bindReq(smallTransfer)).bound).toBe(true);
    const overCap = await bindReq(
      encodeFunctionData({ abi: MOCK_ERC20_ABI, functionName: "transfer", args: [ATTACKER, 60_000_000n] })
    );
    expect(overCap.bound).toBe(false);
    expect(overCap.refusedReason).toMatch(/per-transaction cap/i);

    // 5. Spender allowlist: approving even a well-known router is refused until the owner allowlists it
    //    (regression: an attested approval used to bypass spend caps and protected tokens entirely)
    const ROUTER = "0x2626664c2603336E57B271c5C0b26F421741e481" as Address; // Uniswap SwapRouter02 on Base (trusted spender)
    const approveRouter = encodeFunctionData({ abi: MOCK_ERC20_ABI, functionName: "approve", args: [ROUTER, 40_000_000n] });
    const refusedSpender = await bindReq(approveRouter);
    expect(refusedSpender.verdict).toBe("SAFE");
    expect(refusedSpender.bound).toBe(false);
    expect(refusedSpender.refusedReason).toMatch(/spender allowlist/i);

    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({ address: acctAddr, abi: ACCOUNT_ADMIN_ABI, functionName: "setSpenderAllowed", args: [ROUTER, true] }),
    });
    const boundApprove = await bindReq(approveRouter);
    expect(boundApprove.bound).toBe(true);
    const approveReceipt = await publicClient.waitForTransactionReceipt({
      hash: await agentClient.sendTransaction({
        to: boundApprove.wrappedTx!.to as Address,
        data: boundApprove.wrappedTx!.data as Hex,
        value: 0n,
        gas: 500_000n,
      }),
    });
    expect(approveReceipt.status).toBe("success");
    expect(
      await publicClient.readContract({ address: usdcAddr, abi: ALLOWANCE_ABI, functionName: "allowance", args: [acctAddr, ROUTER] })
    ).toBe(40_000_000n);

    // 6. Owner-protected tokens: once the owner protects USDC, the attester refuses BOTH spending it AND granting
    //    non-zero approvals on it (even to an allowlisted router!)
    await publicClient.waitForTransactionReceipt({
      hash: await ownerClient.writeContract({ address: acctAddr, abi: ACCOUNT_ADMIN_ABI, functionName: "setProtectedTokens", args: [[usdcAddr]] }),
    });
    const refusedProtected = await bindReq(smallTransfer);
    expect(refusedProtected.bound).toBe(false);
    expect(refusedProtected.refusedReason).toMatch(/protected token/i);

    const refusedProtectedApprove = await bindReq(approveRouter);
    expect(refusedProtectedApprove.bound).toBe(false);
    expect(refusedProtectedApprove.refusedReason).toMatch(/protected token/i);
  });
});

describe("Watch Leases — Token Rug Alerts, Approval Compromise, Ready-to-Sign Emergency Txs, SSRF & x402 Gate", () => {
  test("SSRF filter rejects non-HTTPS, localhost, private IPv4/IPv6, cloud metadata, and credentials", () => {
    expect(() => validateWebhookUrl("http://example.com/hook")).toThrow(/HTTPS/i);
    expect(() => validateWebhookUrl("https://localhost/hook")).toThrow(/forbidden/i);
    expect(() => validateWebhookUrl("https://127.0.0.1/hook")).toThrow(/forbidden/i);
    expect(() => validateWebhookUrl("https://169.254.169.254/latest/meta-data/")).toThrow(/forbidden/i);
    expect(() => validateWebhookUrl("https://10.0.0.5/hook")).toThrow(/forbidden/i);
    expect(() => validateWebhookUrl("https://172.16.0.1/hook")).toThrow(/forbidden/i);
    expect(() => validateWebhookUrl("https://192.168.1.10/hook")).toThrow(/forbidden/i);
    expect(() => validateWebhookUrl("https://[::1]/hook")).toThrow(/forbidden/i);
    expect(() => validateWebhookUrl("https://user:pass@example.com/hook")).toThrow(/credentials/i);
    expect(validateWebhookUrl("https://agent.example.com/webhooks/txfirewall")).toBe(
      "https://agent.example.com/webhooks/txfirewall"
    );
  });

  test("Token watch lease fires alerts + delivers HMAC-signed webhook + refuses unexecutable swap on honeypot", async () => {
    const receivedWebhooks: Array<{ raw: string; sig: string | null }> = [];
    const webhookServer = Bun.serve({
      port: 0,
      async fetch(req) {
        receivedWebhooks.push({
          raw: await req.text(),
          sig: req.headers.get("X-TxFirewall-Signature"),
        });
        return new Response("ok", { status: 200 });
      },
    });

    let phase: "baseline" | "tax_spike" | "honeypot" = "baseline";
    const manager = new WatchLeaseManager({
      dbPath: ":memory:",
      allowLocalWebhooks: true,
      minManualCheckIntervalMs: 0,
      skipEmergencySimulation: true,
      snapshotProvider: async (): Promise<WatchSnapshot> => {
        if (phase === "baseline") {
          return {
            kind: "token",
            checkedAt: new Date().toISOString(),
            verdict: "SAFE",
            isProxy: true,
            implementation: "0x1111111111111111111111111111111111111111",
            ownerOrAdmin: "0x3333333333333333333333333333333333333333",
            canSell: true,
            estimatedSellTaxBps: 100,
            liquidityUsd: 80_000,
            dex: "uniswap",
            pairAddress: "0x4444444444444444444444444444444444444444",
            quoteToken: "WETH",
            holderBalanceRaw: "500000000000000000000", // 500 tokens
          };
        }
        if (phase === "tax_spike") {
          return {
            kind: "token",
            checkedAt: new Date().toISOString(),
            verdict: "WARN",
            isProxy: true,
            implementation: "0x2222222222222222222222222222222222222222", // Proxy upgraded!
            ownerOrAdmin: "0x9999999999999999999999999999999999999999", // Owner changed!
            canSell: true, // Still sellable -> exit swap emitted!
            estimatedSellTaxBps: 2000, // 20% sell tax spike!
            liquidityUsd: 10_000, // 87.5% LP pulled!
            dex: "uniswap",
            pairAddress: "0x4444444444444444444444444444444444444444",
            quoteToken: "WETH",
            holderBalanceRaw: "500000000000000000000",
          };
        }
        return {
          kind: "token",
          checkedAt: new Date().toISOString(),
          verdict: "BLOCK",
          isProxy: true,
          implementation: "0x2222222222222222222222222222222222222222",
          ownerOrAdmin: "0x9999999999999999999999999999999999999999",
          canSell: false, // Honeypot activated -> exitExecutable MUST be false!
          estimatedSellTaxBps: 5000,
          liquidityUsd: 10_000,
          dex: "uniswap",
          pairAddress: "0x4444444444444444444444444444444444444444",
          quoteToken: "WETH",
          holderBalanceRaw: "500000000000000000000",
        };
      },
    });

    try {
      const app = createApp({
        x402: { enabled: false },
        disableRateLimit: true,
        watchManager: manager,
      });

      // Abuse check: >24h or <300s interval rejected with 400!
      const abusive = await app.request("/v1/watch/lease", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: "token",
          chain: "base",
          wallet: "0x1111111111111111111111111111111111111111",
          tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          durationHours: 168,
          checkIntervalSec: 60,
        }),
      });
      expect(abusive.status).toBe(400);

      // 1. Create valid 24h token watch lease
      const createRes = await app.request("/v1/watch/lease", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: "token",
          chain: "base",
          wallet: "0x1111111111111111111111111111111111111111",
          tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          durationHours: 24,
          webhookUrl: `http://127.0.0.1:${webhookServer.port}/hook`,
        }),
      });
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as any;
      expect(created.lease.status).toBe("ACTIVE");
      expect(created.pollToken).toMatch(/^wt_/);
      expect(created.webhookSecret).toMatch(/^whsec_/);

      // 2. Unauthenticated poll fails with 401
      const unauth = await app.request(`/v1/watch/lease/${created.lease.id}`);
      expect(unauth.status).toBe(401);

      // 3. Simulate rug while still sellable -> emits exit swap + HMAC-SHA256 signed webhooks!
      phase = "tax_spike";
      const checkRes = await app.request(`/v1/watch/lease/${created.lease.id}/check`, {
        method: "POST",
        headers: { Authorization: `Bearer ${created.pollToken}` },
      });
      expect(checkRes.status).toBe(200);
      const checked = (await checkRes.json()) as any;

      expect(checked.lease.status).toBe("ALERTED");
      const codes = checked.newAlerts.map((a: any) => a.code).sort();
      expect(codes).toEqual([
        "WATCH_LIQUIDITY_PULL",
        "WATCH_OWNER_CHANGED",
        "WATCH_PROXY_UPGRADED",
        "WATCH_SELL_TAX_SPIKE",
      ]);

      const exitTx = checked.newAlerts[0].emergencyTx;
      expect(exitTx.action).toBe("EMERGENCY_EXIT_SWAP");
      expect(exitTx.exitExecutable).toBe(true);
      expect(exitTx.transactions).toHaveLength(2);
      const decodedApprove = decodeFunctionData({
        abi: MOCK_ERC20_ABI,
        data: exitTx.transactions[0].data,
      });
      expect(decodedApprove.functionName).toBe("approve");
      expect(decodedApprove.args[1]).toBe(500000000000000000000n);

      // Verify HMAC-SHA256 signature on delivered webhook!
      expect(receivedWebhooks.length).toBe(4);
      expect(receivedWebhooks[0]!.sig).toMatch(/^t=\d+,v1=[0-9a-f]{64}$/);
      expect(verifyWebhookSignature(created.webhookSecret, receivedWebhooks[0]!.sig!, receivedWebhooks[0]!.raw)).toBe(true);
      expect(verifyWebhookSignature("whsec_wrong", receivedWebhooks[0]!.sig!, receivedWebhooks[0]!.raw)).toBe(false);

      // 4. Transition to honeypot (canSell: false) -> WATCH_SELL_BLOCKED marks exitExecutable=false & refuses to emit blind swap!
      phase = "honeypot";
      const checkRes2 = await app.request(`/v1/watch/lease/${created.lease.id}/check`, {
        method: "POST",
        headers: { Authorization: `Bearer ${created.pollToken}` },
      });
      const checked2 = (await checkRes2.json()) as any;
      expect(checked2.newAlerts).toHaveLength(1);
      expect(checked2.newAlerts[0].code).toBe("WATCH_SELL_BLOCKED");
      expect(checked2.newAlerts[0].emergencyTx.exitExecutable).toBe(false);
      expect(checked2.newAlerts[0].emergencyTx.transactions).toHaveLength(0);
    } finally {
      manager.close();
      webhookServer.stop(true);
    }
  });

  test("Approval watch lease alerts on compromised/upgraded spender with ready-to-sign approve(spender, 0) revoke tx", async () => {
    let phase: "baseline" | "compromised" = "baseline";
    const spender = "0x5555555555555555555555555555555555555555";
    const manager = new WatchLeaseManager({
      dbPath: ":memory:",
      minManualCheckIntervalMs: 0,
      skipEmergencySimulation: true,
      snapshotProvider: async (): Promise<WatchSnapshot> => {
        if (phase === "baseline") {
          return {
            kind: "approval",
            checkedAt: new Date().toISOString(),
            allowanceRaw: "1000000000",
            spenderCodeHash: "0x" + "11".repeat(32),
            spenderIsProxy: true,
            spenderImplementation: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            spenderThreatCodes: [],
          };
        }
        return {
          kind: "approval",
          checkedAt: new Date().toISOString(),
          allowanceRaw: "1000000000",
          spenderCodeHash: "0x" + "11".repeat(32),
          spenderIsProxy: true,
          spenderImplementation: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          spenderThreatCodes: ["GOPLUS_PHISHING_ACTIVITY"],
        };
      },
    });

    try {
      const created = await manager.createLease({
        kind: "approval",
        chain: "base",
        wallet: "0x1111111111111111111111111111111111111111",
        tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        spender,
        durationHours: 24,
        checkIntervalSec: 300,
      });

      phase = "compromised";
      const res = await manager.checkLeaseNow(created.lease.id, created.pollToken, { bypassCooldown: true });
      expect(res).not.toBeNull();
      const codes = res!.newAlerts.map((a) => a.code).sort();
      expect(codes).toEqual(["WATCH_SPENDER_COMPROMISED", "WATCH_SPENDER_PROXY_UPGRADED"]);

      const revokeAction = res!.newAlerts[0]!.emergencyTx;
      expect(revokeAction.action).toBe("REVOKE_ERC20_APPROVAL");
      expect(revokeAction.transactions).toHaveLength(1);
      const decoded = decodeFunctionData({
        abi: MOCK_ERC20_ABI,
        data: revokeAction.transactions[0]!.data as Hex,
      });
      expect(decoded.functionName).toBe("approve");
      expect(String(decoded.args[0]).toLowerCase()).toBe(spender.toLowerCase());
      expect(decoded.args[1]).toBe(0n);
    } finally {
      manager.close();
    }
  });

  test("x402 v2 paywall gates POST /v1/tx/bind & POST /v1/watch/lease while keeping GET /v1/attester & active lease polling free", async () => {
    const mockFacilitator: any = {
      getSupported: async () => ({
        kinds: [
          { x402Version: 2, scheme: "exact", network: "eip155:8453" },
          { x402Version: 2, scheme: "exact", network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" },
        ],
        extensions: ["bazaar"],
        signers: {},
      }),
      verify: async () => ({ isValid: false, invalidReason: "mock" }),
      settle: async () => ({ success: false, errorReason: "mock" }),
    };

    const manager = new WatchLeaseManager({
      dbPath: ":memory:",
      snapshotProvider: async () => ({
        kind: "approval",
        checkedAt: new Date().toISOString(),
        allowanceRaw: "100",
        spenderCodeHash: "0x" + "aa".repeat(32),
        spenderIsProxy: false,
        spenderImplementation: null,
        spenderThreatCodes: [],
      }),
    });

    try {
      // Pre-create a lease directly so we can verify free polling under active x402 paywall
      const existing = await manager.createLease({
        kind: "approval",
        chain: "base",
        wallet: "0x1111111111111111111111111111111111111111",
        tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        spender: "0x2626664c2603336E57B271c5C0b26F421741e481",
        durationHours: 24,
        checkIntervalSec: 300,
      });

      const paidApp = createApp({
        x402: {
          enabled: true,
          basePayTo: "0x1111111111111111111111111111111111111111",
          facilitatorClient: mockFacilitator,
          syncFacilitatorOnStart: true,
        },
        disableRateLimit: true,
        watchManager: manager,
        attesterPrivateKey: ATTESTER_PK,
      });

      // 1. POST /v1/tx/bind -> HTTP 402
      const bindRes = await paidApp.request("/v1/tx/bind", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chain: "base",
          from: "0x1111111111111111111111111111111111111111",
          to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        }),
      });
      expect(bindRes.status).toBe(402);
      expect(bindRes.headers.get("PAYMENT-REQUIRED")).toBeTruthy();

      // 2. POST /v1/watch/lease -> HTTP 402
      const leaseRes = await paidApp.request("/v1/watch/lease", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: "approval",
          chain: "base",
          wallet: "0x1111111111111111111111111111111111111111",
          tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          spender: "0x2626664c2603336E57B271c5C0b26F421741e481",
        }),
      });
      expect(leaseRes.status).toBe(402);
      expect(leaseRes.headers.get("PAYMENT-REQUIRED")).toBeTruthy();

      // 3. GET /v1/attester -> FREE (200)
      const attesterRes = await paidApp.request("/v1/attester");
      expect(attesterRes.status).toBe(200);
      const attesterJson = (await attesterRes.json()) as any;
      expect(attesterJson.attesterAddress).toBe(privateKeyToAccount(ATTESTER_PK).address);
      expect(attesterJson.ephemeralDevKey).toBe(false);

      // 4. GET /v1/watch/lease/:id with valid pollToken -> FREE (200)
      const pollRes = await paidApp.request(`/v1/watch/lease/${existing.lease.id}`, {
        headers: { Authorization: `Bearer ${existing.pollToken}` },
      });
      expect(pollRes.status).toBe(200);
      const pollJson = (await pollRes.json()) as any;
      expect(pollJson.lease.id).toBe(existing.lease.id);
    } finally {
      manager.close();
    }
  });
});
