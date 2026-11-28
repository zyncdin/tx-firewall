import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { x402Facilitator } from "@x402/core/facilitator";
import { toFacilitatorEvmSigner } from "@x402/evm";
import { ExactEvmScheme as ExactEvmFacilitatorScheme } from "@x402/evm/exact/facilitator";
import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  http,
  keccak256,
  parseAbi,
  parseEther,
  parseSignature,
  publicActions,
  serializeSignature,
  toFunctionSelector,
  type Address,
  type Hex,
} from "viem";
import { generatePrivateKey, privateKeyToAccount, sign } from "viem/accounts";
import { createApp } from "../src/app.ts";
import { EVM_CHAINS } from "../src/config.ts";
import { runEvmAddressRisk } from "../src/engines/evm/addressRisk.ts";
import { createRemoteCaller } from "../src/mcp/remoteClient.ts";
import { executeTxBind } from "../src/services/binding.ts";
import { WatchLeaseManager } from "../src/services/watchLeases.ts";

/**
 * End-to-end tests against REAL deployed contracts on a LOCAL Anvil fork of Base:
 *   A. the official Safe v1.4.1 AND v1.3.0 (singleton + proxy factory) with TxFirewallSafeGuard installed,
 *      including a nested-execTransaction reentrancy attempt by a contract that is a Safe owner
 *   B. a real EIP-7702 delegation to TxFirewallAccount, including a real USDC EIP-3009 transfer signed by the EOA
 *   C. a real x402 payment: the library's own client and facilitator, settling real USDC, driven through the
 *      same pay-and-retry code the stdio MCP client uses
 *
 * Nothing here touches a live network: every transaction goes to the local fork, signed with throwaway random keys.
 * Needs `anvil` on PATH and network access to a public Base RPC, so it only runs with RUN_LIVE_TESTS=1.
 */
const RUN_LIVE = process.env.RUN_LIVE_TESTS === "1";
const liveDescribe = RUN_LIVE ? describe : describe.skip;

// Fresh random keys for every actor, funded on the fork with anvil_setBalance.
// Do NOT use Anvil's well-known dev keys here: on Base mainnet every one of those addresses is already
// EIP-7702-delegated to a third-party sweeper contract, and the fork inherits that state (USDC then routes their
// signature checks through the sweeper's code and rejects them).
const PK = {
  deployer: generatePrivateKey(), // guard owner / deployer / funder
  agent: generatePrivateKey(), // agent session key / outsider
  eoa7702: generatePrivateKey(), // EOA that delegates via EIP-7702
  safeOwner: generatePrivateKey(),
  relayer: generatePrivateKey(), // x402 facilitator relayer
  payer: generatePrivateKey(), // x402 paying client wallet
  attester: generatePrivateKey(), // TxFirewall attester
} satisfies Record<string, Hex>;

const FORK_RPCS = ["https://base-rpc.publicnode.com", "https://mainnet.base.org", "https://base.drpc.org"];
const USDC = EVM_CHAINS.base.usdc;
const USDC_WHALE = "0xb125E6687d4313864e53df431d5425969c15Eb2F" as Address; // Compound cUSDCv3 (holds >1M USDC)

// Official Safe deployments on Base (L2 singleton, proxy factory, compatibility fallback handler)
interface SafeDeployment {
  version: string;
  singleton: Address;
  factory: Address;
  fallbackHandler: Address;
}
const SAFE_VERSIONS: SafeDeployment[] = [
  {
    version: "1.4.1",
    singleton: "0x29fcB43b46531BcA003ddC8FCB67FFE91900C762",
    factory: "0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67",
    fallbackHandler: "0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99",
  },
  {
    version: "1.3.0",
    singleton: "0x3E5c63644E683549055b9Be8653de26E0B4CD36E",
    factory: "0xa6B71E26C5e0845f74c812102Ca7114b6a896AB2",
    fallbackHandler: "0xf48f2B2d2a534e402487b3ee7C18c33Aec0Fe5e4",
  },
];
const SAFE_CASES = SAFE_VERSIONS.map((sv) => [sv.version, sv] as const);
const WETH = "0x4200000000000000000000000000000000000006" as Address;
const SAFE_SENTINEL = "0x0000000000000000000000000000000000000001" as Address;
const ZERO = "0x0000000000000000000000000000000000000000" as Address;
/** A never-used address (forked mainnet state means memorable addresses can already hold tokens). */
const freshAddress = (): Address => privateKeyToAccount(generatePrivateKey()).address;
// keccak256("guard_manager.guard.address")
const SAFE_GUARD_SLOT = "0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8" as Hex;

const ERC20_ABI = parseAbi([
  "function balanceOf(address) view returns (uint256)",
  "function transfer(address to, uint256 amount) returns (bool)",
  "function approve(address spender, uint256 amount) returns (bool)",
  "function transferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce,uint8 v,bytes32 r,bytes32 s)",
]);
const SAFE_ABI = parseAbi([
  "function setup(address[] _owners, uint256 _threshold, address to, bytes data, address fallbackHandler, address paymentToken, uint256 payment, address paymentReceiver)",
  "function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures) payable returns (bool)",
  "function setGuard(address guard)",
  "function enableModule(address module)",
  "function disableModule(address prevModule, address module)",
  "function VERSION() view returns (string)",
]);
const FACTORY_ABI = parseAbi([
  "function createProxyWithNonce(address _singleton, bytes initializer, uint256 saltNonce) returns (address proxy)",
]);
const POLICY_ABI = parseAbi([
  "function initialize(address initialOwner, address attester, address initialSessionKey)",
  "function setSpendCap(address token, uint256 perTxCap, uint256 dailyCap)",
  "function setSpenderAllowed(address spender, bool allowed)",
  "function setTargetAllowed(address target, bool allowed)",
  "function authorizeOwnerAdminCall(address to, uint256 value, bytes32 dataHash, uint8 operation)",
  "function safeHasModules() view returns (bool)",
  "function attestNonce() view returns (uint256)",
  "function nonce() view returns (uint256)",
  "function trustedAttester() view returns (address)",
]);

function artifact(rel: string): { abi: readonly unknown[]; bytecode: { object: Hex } } {
  return JSON.parse(readFileSync(resolve(import.meta.dir, "..", "contracts", "out", rel), "utf8"));
}

liveDescribe("Fork end-to-end — real Safe 1.4.1 + 1.3.0, real EIP-7702 delegation, real x402 payment", () => {
  let anvilProc: ReturnType<typeof Bun.spawn> | null = null;
  let anvilUrl = "";

  const acct = Object.fromEntries(Object.entries(PK).map(([k, v]) => [k, privateKeyToAccount(v)])) as {
    [K in keyof typeof PK]: ReturnType<typeof privateKeyToAccount>;
  };
  // Loosely typed on purpose: this file drives many unrelated contracts through one client
  let pub: any;
  const wallets: Record<keyof typeof PK, any> = {} as Record<keyof typeof PK, any>;

  const rpc = async <T = unknown>(method: string, params: unknown[]): Promise<{ result?: T; error?: { message: string; data?: string } }> => {
    const res = await fetch(anvilUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    return (await res.json()) as { result?: T; error?: { message: string; data?: string } };
  };

  const mined = async (hash: Hex) => {
    const receipt = await pub.waitForTransactionReceipt({ hash });
    return receipt;
  };
  const send = async (who: keyof typeof PK, to: Address, data: Hex, value = 0n) => {
    const receipt = await mined(
      await wallets[who].sendTransaction({ account: acct[who], chain: null, to, data, value, gas: 3_000_000n })
    );
    return receipt;
  };
  /** eth_call that returns the 4-byte revert selector (or null when the call succeeds). */
  const revertSelector = async (from: Address, to: Address, data: Hex): Promise<string | null> => {
    const r = await rpc<string>("eth_call", [{ from, to, data, gas: "0x2dc6c0" }, "latest"]);
    if (!r.error) return null;
    const d = typeof r.error.data === "string" ? r.error.data : "";
    return d.length >= 10 ? d.slice(0, 10) : `reverted:${r.error.message}`;
  };
  const usdcBalance = (who: Address) => pub.readContract({ address: USDC, abi: ERC20_ABI, functionName: "balanceOf", args: [who] });
  const fundUsdc = async (to: Address, amount: bigint) => {
    await rpc("anvil_impersonateAccount", [USDC_WHALE]);
    await rpc("anvil_setBalance", [USDC_WHALE, "0x56BC75E2D63100000"]);
    const r = await rpc<Hex>("eth_sendTransaction", [
      { from: USDC_WHALE, to: USDC, data: encodeFunctionData({ abi: ERC20_ABI, functionName: "transfer", args: [to, amount] }) },
    ]);
    if (!r.result) throw new Error(`USDC funding failed: ${r.error?.message}`);
    await mined(r.result);
    await rpc("anvil_stopImpersonatingAccount", [USDC_WHALE]);
  };
  const bindOpts = () => ({ rpcUrlOverride: anvilUrl, attesterPrivateKey: PK.attester as Hex, skipExternalThreatIntel: true });

  beforeAll(async () => {
    const port = 20545 + Math.floor(Math.random() * 1000);
    anvilUrl = `http://127.0.0.1:${port}`;
    let started = false;
    for (const forkUrl of FORK_RPCS) {
      anvilProc = Bun.spawn(["anvil", "--fork-url", forkUrl, "--port", String(port), "--hardfork", "prague", "--silent"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      const deadline = Date.now() + 25_000;
      while (Date.now() < deadline) {
        const r = await rpc<string>("eth_chainId", []).catch(() => null);
        if (r?.result === "0x2105") {
          started = true;
          break;
        }
        await Bun.sleep(250);
      }
      if (started) break;
      anvilProc.kill();
      anvilProc = null;
    }
    if (!started) throw new Error("Could not start an Anvil fork of Base from any public RPC");

    // Plain chain definition for the local fork (chain id 8453, no OP-stack transaction formatters needed)
    const chain = {
      id: 8453,
      name: "Base (local Anvil fork)",
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [anvilUrl] } },
    } as const;
    const transport = http(anvilUrl, { timeout: 60_000 });
    pub = createPublicClient({ chain, transport, cacheTime: 0 });
    for (const k of Object.keys(PK) as Array<keyof typeof PK>) {
      wallets[k] = createWalletClient({ account: acct[k], chain, transport });
      await rpc("anvil_setBalance", [acct[k].address, "0x56BC75E2D63100000"]); // 100 ETH
    }
  }, 120_000);

  afterAll(() => {
    if (anvilProc) {
      anvilProc.kill();
      anvilProc = null;
    }
  });

  // ==========================================================================================
  // A. Official Safe (v1.4.1 and v1.3.0) + TxFirewallSafeGuard
  // ==========================================================================================
  test.each(SAFE_CASES)(
    "A. real Safe %s: guard installs, binds a capped transfer, and blocks self-calls, refund drains, outsiders and modules",
    async (_version, sv) => {
      const owner = acct.safeOwner.address;
      const guardOwner = acct.deployer.address;
      const attester = acct.attester.address;
      const recipient = freshAddress();
      const attacker = acct.agent.address;
      const attackerUsdcBefore = await usdcBalance(attacker);

      // 1. Create a real 1-of-1 Safe through the official proxy factory
      const initializer = encodeFunctionData({
        abi: SAFE_ABI,
        functionName: "setup",
        args: [[owner], 1n, ZERO, "0x", sv.fallbackHandler, ZERO, 0n, ZERO],
      });
      const { result: safe, request } = await pub.simulateContract({
        account: acct.deployer,
        address: sv.factory,
        abi: FACTORY_ABI,
        functionName: "createProxyWithNonce",
        args: [sv.singleton, initializer, BigInt(Date.now())],
      });
      await mined(await wallets.deployer.writeContract(request as any));
      expect(await pub.readContract({ address: safe, abi: SAFE_ABI, functionName: "VERSION" })).toBe(sv.version);

      // Pre-validated owner signature: r = owner, s = 0, v = 1 (valid when the owner is msg.sender)
      const ownerSig = (`0x${owner.slice(2).toLowerCase().padStart(64, "0")}${"0".repeat(64)}01`) as Hex;
      const execData = (
        to: Address,
        data: Hex,
        gas: { safeTxGas?: bigint; baseGas?: bigint; gasPrice?: bigint; gasToken?: Address; refundReceiver?: Address } = {}
      ) =>
        encodeFunctionData({
          abi: SAFE_ABI,
          functionName: "execTransaction",
          args: [to, 0n, data, 0, gas.safeTxGas ?? 0n, gas.baseGas ?? 0n, gas.gasPrice ?? 0n, gas.gasToken ?? ZERO, gas.refundReceiver ?? ZERO, ownerSig],
        });

      // 2. Deploy the guard for this Safe and install it with a real Safe transaction
      const guardArt = artifact("TxFirewallSafeGuard.sol/TxFirewallSafeGuard.json");
      const guard = (
        await mined(
          await wallets.deployer.deployContract({
            account: acct.deployer,
            chain: null,
            abi: guardArt.abi as any,
            bytecode: guardArt.bytecode.object,
            args: [safe, guardOwner, attester],
          })
        )
      ).contractAddress!;
      const setGuardData = encodeFunctionData({ abi: SAFE_ABI, functionName: "setGuard", args: [guard] });
      expect((await send("safeOwner", safe, execData(safe, setGuardData))).status).toBe("success");
      const guardSlot = await pub.getStorageAt({ address: safe, slot: SAFE_GUARD_SLOT });
      expect(`0x${guardSlot!.slice(26)}`.toLowerCase()).toBe(guard.toLowerCase());

      await fundUsdc(safe, 1_000_000_000n); // 1,000 USDC
      const transfer = (amount: bigint) =>
        encodeFunctionData({ abi: ERC20_ABI, functionName: "transfer", args: [recipient, amount] });
      const bind = (data: Hex, to: Address = USDC) =>
        executeTxBind(
          {
            chain: "base",
            from: safe,
            to,
            data,
            value: "0",
            mode: "safe_guard",
            guardAddress: guard,
            requireAttestation: true,
            maxSlippageBps: 100,
            maxLossBufferBps: 100,
            ttlSeconds: 300,
            protectedTokens: [],
            allowWarn: false,
          },
          bindOpts()
        );

      // 3. Default-closed policy on a real Safe. Targets first: nothing is callable until the owner allowlists it.
      const closedTarget = await bind(transfer(10_000_000n));
      expect(closedTarget.bound).toBe(false);
      expect(closedTarget.refusedReason).toMatch(/not on the owner-configured on-chain allowlist/i);
      await send("deployer", guard, encodeFunctionData({ abi: POLICY_ABI, functionName: "setTargetAllowed", args: [USDC, true] }));

      //    Then outflows: no cap -> the attester refuses, and so does the chain
      const uncapped = await bind(transfer(10_000_000n));
      expect(uncapped.bound).toBe(false);
      expect(uncapped.refusedReason).toMatch(/no owner spend cap/i);

      await send("deployer", guard, encodeFunctionData({ abi: POLICY_ABI, functionName: "setSpendCap", args: [USDC, 100_000_000n, 150_000_000n] }));

      // 4. Happy path: bind -> owner arms -> real Safe.execTransaction -> USDC moves
      const bound = await bind(transfer(10_000_000n));
      expect(bound.bound).toBe(true);
      expect(bound.verdict).toBe("SAFE");

      //    An outsider holding the same valid attestation cannot arm it (no nonce burning)
      expect(await revertSelector(attacker, guard, bound.wrappedTx!.data as Hex)).toBe(toFunctionSelector("Unauthorized()"));
      expect(await pub.readContract({ address: guard, abi: POLICY_ABI, functionName: "attestNonce" })).toBe(0n);

      expect((await send("safeOwner", guard, bound.wrappedTx!.data as Hex)).status).toBe("success");

      //    Refund-parameter drain on the REAL Safe: gasPrice / gasToken / refundReceiver set -> guard reverts
      const drainAttempt = execData(USDC, transfer(10_000_000n), {
        safeTxGas: 100_000n,
        baseGas: 500_000_000n,
        gasPrice: 1n,
        gasToken: USDC,
        refundReceiver: attacker,
      });
      expect(await revertSelector(owner, safe, drainAttempt)).toBe(toFunctionSelector("GasRefundForbidden()"));

      expect((await send("safeOwner", safe, execData(USDC, transfer(10_000_000n)))).status).toBe("success");
      expect(await usdcBalance(recipient)).toBe(10_000_000n);
      expect(await usdcBalance(attacker)).toBe(attackerUsdcBefore);

      // 5. The Safe owner cannot remove the guard or add a module through the Safe itself
      const removeGuard = encodeFunctionData({ abi: SAFE_ABI, functionName: "setGuard", args: [ZERO] });
      const module = "0x00000000000000000000000000000000000d0d00" as Address;
      const enableModule = encodeFunctionData({ abi: SAFE_ABI, functionName: "enableModule", args: [module] });
      expect(await revertSelector(owner, safe, execData(safe, removeGuard))).toBe(toFunctionSelector("SelfOrGuardCallBlocked()"));
      expect(await revertSelector(owner, safe, execData(safe, enableModule))).toBe(toFunctionSelector("SelfOrGuardCallBlocked()"));
      expect((await bind(removeGuard, safe)).refusedReason).toMatch(/self-calls/i);

      //    A transfer above the owner's per-tx cap is refused before signing
      const overCap = await bind(transfer(120_000_000n));
      expect(overCap.bound).toBe(false);
      expect(overCap.refusedReason).toMatch(/per-transaction cap/i);

      // 6. Modules: the guard reads the real Safe's module list. With a module enabled (only possible through a
      //    one-time authorization by the guard owner) both the guard and the attester refuse to operate.
      expect(await pub.readContract({ address: guard, abi: POLICY_ABI, functionName: "safeHasModules" })).toBe(false);
      await send("deployer", guard, encodeFunctionData({ abi: POLICY_ABI, functionName: "authorizeOwnerAdminCall", args: [safe, 0n, keccak256(enableModule), 0] }));
      expect((await send("safeOwner", safe, execData(safe, enableModule))).status).toBe("success");
      expect(await pub.readContract({ address: guard, abi: POLICY_ABI, functionName: "safeHasModules" })).toBe(true);

      const withModule = await bind(transfer(5_000_000n));
      expect(withModule.bound).toBe(false);
      expect(withModule.refusedReason).toMatch(/module/i);
      expect(await revertSelector(owner, safe, execData(USDC, transfer(5_000_000n)))).toBe(toFunctionSelector("ModulesEnabledOnSafe()"));

      //    Removing the module (again via guard-owner authorization) restores normal operation
      const disableModule = encodeFunctionData({ abi: SAFE_ABI, functionName: "disableModule", args: [SAFE_SENTINEL, module] });
      await send("deployer", guard, encodeFunctionData({ abi: POLICY_ABI, functionName: "authorizeOwnerAdminCall", args: [safe, 0n, keccak256(disableModule), 0] }));
      expect((await send("safeOwner", safe, execData(safe, disableModule))).status).toBe("success");
      expect(await pub.readContract({ address: guard, abi: POLICY_ABI, functionName: "safeHasModules" })).toBe(false);
      expect((await bind(transfer(5_000_000n))).bound).toBe(true);
    },
    300_000
  );

  // ==========================================================================================
  // A2. Reentrancy on the real Safe: a nested execTransaction must not disarm the outer checks
  // ==========================================================================================
  test.each(SAFE_CASES)(
    "A2. real Safe %s: an owner contract cannot use a nested Safe transaction to skip post-conditions and spend caps",
    async (_version, sv) => {
      const owner = acct.safeOwner.address;
      const attackerAddr = freshAddress();
      const guardArt = artifact("TxFirewallSafeGuard.sol/TxFirewallSafeGuard.json");
      const drainerArt = artifact("RealSafeReentrancy.sol/RealSafeReentrantOwner.json");
      const REENTRANCY = toFunctionSelector("Reentrancy()");

      const deploy = async (art: { abi: readonly unknown[]; bytecode: { object: Hex } }, args: unknown[]) =>
        (
          await mined(
            await wallets.deployer.deployContract({ account: acct.deployer, chain: null, abi: art.abi as any, bytecode: art.bytecode.object, args })
          )
        ).contractAddress as Address;

      // The attacker: a contract that is one of the Safe's owners and already holds a USDC allowance from the Safe
      const drainer = await deploy(drainerArt, [USDC, attackerAddr]);
      const initializer = encodeFunctionData({
        abi: SAFE_ABI,
        functionName: "setup",
        args: [[owner, drainer], 1n, ZERO, "0x", sv.fallbackHandler, ZERO, 0n, ZERO],
      });
      const { result: safe, request } = await pub.simulateContract({
        account: acct.deployer,
        address: sv.factory,
        abi: FACTORY_ABI,
        functionName: "createProxyWithNonce",
        args: [sv.singleton, initializer, BigInt(Date.now()) + 7n],
      });
      await mined(await wallets.deployer.writeContract(request as any));
      expect(await pub.readContract({ address: safe, abi: SAFE_ABI, functionName: "VERSION" })).toBe(sv.version);

      // Pre-validated signatures (r = owner, s = 0, v = 1): valid when that owner is msg.sender
      const preValidated = (who: Address) => (`0x${who.slice(2).toLowerCase().padStart(64, "0")}${"0".repeat(64)}01`) as Hex;
      const execData = (to: Address, data: Hex, signer: Address = owner) =>
        encodeFunctionData({
          abi: SAFE_ABI,
          functionName: "execTransaction",
          args: [to, 0n, data, 0, 0n, 0n, 0n, ZERO, ZERO, preValidated(signer)],
        });

      await fundUsdc(safe, 1_000_000_000n); // 1,000 USDC
      const maxApprove = encodeFunctionData({ abi: ERC20_ABI, functionName: "approve", args: [drainer, 2n ** 256n - 1n] });
      expect((await send("safeOwner", safe, execData(USDC, maxApprove))).status).toBe("success"); // before the guard exists

      const guard = await deploy(guardArt, [safe, acct.deployer.address, acct.attester.address]);
      const setGuardData = encodeFunctionData({ abi: SAFE_ABI, functionName: "setGuard", args: [guard] });
      expect((await send("safeOwner", safe, execData(safe, setGuardData))).status).toBe("success");
      for (const target of [drainer, WETH]) {
        await send("deployer", guard, encodeFunctionData({ abi: POLICY_ABI, functionName: "setTargetAllowed", args: [target, true] }));
      }
      await send("deployer", guard, encodeFunctionData({ abi: POLICY_ABI, functionName: "setSpendCap", args: [USDC, 100_000_000n, 150_000_000n] }));

      // Attestations are signed directly with the attester key: the scenario assumes the attester was deceived
      // (a contract that behaves differently at simulation time), which is exactly what the on-chain checks are for.
      type Pc = { deadline: bigint; maxBlock: bigint; nonce: bigint; balances: Array<{ token: Address; minDelta: bigint }>; approvals: never[] };
      const deadline = (await pub.getBlock()).timestamp + 3_600n;
      const armData = async (to: Address, data: Hex, pc: Pc): Promise<Hex> => {
        const digest = (await pub.readContract({
          address: guard,
          abi: guardArt.abi as any,
          functionName: "computeSafeAttestationDigest",
          args: [to, 0n, keccak256(data), 0, pc],
        })) as Hex;
        const sig = serializeSignature(await sign({ hash: digest, privateKey: PK.attester }));
        return encodeFunctionData({ abi: guardArt.abi as any, functionName: "armAttestation", args: [to, 0n, keccak256(data), 0, pc, sig] });
      };
      const emptyPc = (nonce: bigint): Pc => ({ deadline, maxBlock: 0n, nonce, balances: [], approvals: [] });
      const noUsdcLossPc = (nonce: bigint): Pc => ({ ...emptyPc(nonce), balances: [{ token: USDC, minDelta: 0n }] });

      // The nested transaction the attacker wants to slip in: a harmless call, validly attested for the NEXT nonce
      const nestedData = encodeFunctionData({ abi: ERC20_ABI, functionName: "balanceOf", args: [drainer] });
      const primeNested = async (nestedNonce: bigint) => {
        const arm = await armData(WETH, nestedData, emptyPc(nestedNonce));
        const nested = execData(WETH, nestedData, drainer);
        const prime = encodeFunctionData({ abi: drainerArt.abi as any, functionName: "prime", args: [safe, guard, arm, nested] });
        expect((await send("deployer", drainer, prime)).status).toBe("success");
      };
      const drainerView = (fn: string) => pub.readContract({ address: drainer, abi: drainerArt.abi as any, functionName: fn });

      // 1. Probe (no funds moved): inside a real Safe transaction, both reentrant entry points refuse with Reentrancy()
      await primeNested(1n);
      const probe = encodeFunctionData({ abi: drainerArt.abi as any, functionName: "probe" });
      expect((await send("safeOwner", guard, await armData(drainer, probe, noUsdcLossPc(0n)))).status).toBe("success");
      expect((await send("safeOwner", safe, execData(drainer, probe))).status).toBe("success");
      expect(await drainerView("reentryAttempts")).toBe(1n);
      expect(await drainerView("lastArmOk")).toBe(false);
      expect(await drainerView("lastArmError")).toBe(REENTRANCY);
      expect(await drainerView("lastNestedOk")).toBe(false);
      expect(await drainerView("lastNestedError")).toBe(REENTRANCY);
      expect(await pub.readContract({ address: guard, abi: POLICY_ABI, functionName: "attestNonce" })).toBe(1n); // nested arm did not land

      // 2. The attack itself: drain 500 USDC (cap: 100 per tx) and try to disarm the guard. The outer snapshot is
      //    intact, so the outer post-condition fires and the whole Safe transaction reverts.
      await primeNested(2n);
      const attack = encodeFunctionData({ abi: drainerArt.abi as any, functionName: "attack", args: [500_000_000n] });
      expect((await send("safeOwner", guard, await armData(drainer, attack, noUsdcLossPc(1n)))).status).toBe("success");
      expect(await revertSelector(owner, safe, execData(drainer, attack))).toBe(
        toFunctionSelector("BalancePostConditionFailed(address,int256,int256)")
      );
      expect((await send("safeOwner", safe, execData(drainer, attack))).status).toBe("reverted");
      expect(await usdcBalance(safe)).toBe(1_000_000_000n);
      expect(await usdcBalance(attackerAddr)).toBe(0n);
    },
    300_000
  );

  // ==========================================================================================
  // B. Real EIP-7702 delegation to TxFirewallAccount
  // ==========================================================================================
  test(
    "B. real EIP-7702 delegation: agent key is bound by owner policy, root key still signs real USDC EIP-3009",
    async () => {
      const eoa = acct.eoa7702.address;
      const agent = acct.agent.address;
      const recipient = freshAddress();

      // 1. Deploy the implementation, then delegate the EOA to it with a real type-4 (EIP-7702) transaction
      const accountArt = artifact("TxFirewallAccount.sol/TxFirewallAccount.json");
      const impl = (
        await mined(
          await wallets.deployer.deployContract({ account: acct.deployer, chain: null, abi: accountArt.abi as any, bytecode: accountArt.bytecode.object, args: [] })
        )
      ).contractAddress!;

      const authorization = await wallets.eoa7702.signAuthorization({ account: acct.eoa7702, contractAddress: impl, executor: "self" });
      const initReceipt = await mined(
        await wallets.eoa7702.sendTransaction({
          account: acct.eoa7702,
          chain: null,
          authorizationList: [authorization],
          to: eoa,
          // owner = address(0): the root EOA key itself is the owner
          data: encodeFunctionData({ abi: POLICY_ABI, functionName: "initialize", args: [ZERO, acct.attester.address, agent] }),
          gas: 1_000_000n,
        })
      );
      expect(initReceipt.status).toBe("success");
      const code = await pub.getCode({ address: eoa });
      expect(code?.toLowerCase()).toBe(`0xef0100${impl.slice(2).toLowerCase()}`);
      expect(await pub.readContract({ address: eoa, abi: POLICY_ABI, functionName: "trustedAttester" })).toBe(acct.attester.address);

      // 2. The advisory API recognises the delegated EOA for what it is (engine pointed at the fork for this call)
      const savedRpcs = [...EVM_CHAINS.base.rpcs];
      EVM_CHAINS.base.rpcs.splice(0, EVM_CHAINS.base.rpcs.length, anvilUrl);
      try {
        const risk = await runEvmAddressRisk({ chain: "base", address: eoa });
        expect(risk.classification).toBe("EIP7702_DELEGATED_EOA");
        expect((risk.details as { delegate: string }).delegate.toLowerCase()).toBe(impl.toLowerCase());
        expect(risk.riskFlags.some((f) => f.code === "EIP7702_DELEGATED_TO_UNVERIFIED_CODE")).toBe(true);
        expect(risk.riskFlags.some((f) => f.code === "TINY_CUSTOM_BYTECODE")).toBe(false);
      } finally {
        EVM_CHAINS.base.rpcs.splice(0, EVM_CHAINS.base.rpcs.length, ...savedRpcs);
      }

      // 3. The agent key cannot configure the account; only the root key can (calling itself)
      const setCap = encodeFunctionData({ abi: POLICY_ABI, functionName: "setSpendCap", args: [USDC, 50_000_000n, 100_000_000n] });
      expect(await revertSelector(agent, eoa, setCap)).toBe(toFunctionSelector("Unauthorized()"));
      expect((await send("eoa7702", eoa, setCap)).status).toBe("success");
      expect(
        (await send("eoa7702", eoa, encodeFunctionData({ abi: POLICY_ABI, functionName: "setTargetAllowed", args: [USDC, true] }))).status
      ).toBe("success");

      await fundUsdc(eoa, 500_000_000n); // 500 USDC
      const bind = (amount: bigint) =>
        executeTxBind(
          {
            chain: "base",
            from: eoa,
            to: USDC,
            data: encodeFunctionData({ abi: ERC20_ABI, functionName: "transfer", args: [recipient, amount] }),
            value: "0",
            mode: "eip7702",
            requireAttestation: true,
            maxSlippageBps: 100,
            maxLossBufferBps: 100,
            ttlSeconds: 300,
            protectedTokens: [],
            allowWarn: false,
          },
          bindOpts()
        );

      // 4. Agent executes a bound, capped transfer from the delegated EOA
      const bound = await bind(5_000_000n);
      expect(bound.bound).toBe(true);
      expect(bound.preflight.riskFlags.some((f) => f.code === "SENDER_IS_EIP7702_DELEGATED")).toBe(true);
      expect((await send("agent", eoa, bound.wrappedTx!.data as Hex)).status).toBe("success");
      expect(await usdcBalance(recipient)).toBe(5_000_000n);
      expect(await pub.readContract({ address: eoa, abi: POLICY_ABI, functionName: "nonce" })).toBe(1n);

      //    Over the per-tx cap: refused by the attester
      const overCap = await bind(60_000_000n);
      expect(overCap.bound).toBe(false);
      expect(overCap.refusedReason).toMatch(/per-transaction cap/i);

      //    The agent cannot bypass the guard by calling the token "as" the account directly either:
      //    a plain call from the agent to executeBound without an attestation reverts
      const raw = bound.wrappedTx!.data as Hex; // replay of a consumed attestation
      expect(await revertSelector(agent, eoa, raw)).toBe(toFunctionSelector("InvalidNonce(uint256,uint256)"));

      // 5. REAL USDC EIP-3009 from the delegated EOA: signed by the root key, validated by USDC through ERC-1271
      const eip3009 = async (signer: keyof typeof PK, nonce: Hex) => {
        const validBefore = BigInt(Math.floor(Date.now() / 1000) + 3600);
        const sig = await acct[signer].signTypedData({
          domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC },
          types: {
            TransferWithAuthorization: [
              { name: "from", type: "address" },
              { name: "to", type: "address" },
              { name: "value", type: "uint256" },
              { name: "validAfter", type: "uint256" },
              { name: "validBefore", type: "uint256" },
              { name: "nonce", type: "bytes32" },
            ],
          },
          primaryType: "TransferWithAuthorization",
          message: { from: eoa, to: recipient, value: 1_000_000n, validAfter: 0n, validBefore, nonce },
        });
        const { r, s, v } = parseSignature(sig);
        return encodeFunctionData({
          abi: ERC20_ABI,
          functionName: "transferWithAuthorization",
          args: [eoa, recipient, 1_000_000n, 0n, validBefore, nonce, Number(v), r, s],
        });
      };
      //    Signed by the agent key: USDC rejects it (session keys never validate under ERC-1271)
      expect(await revertSelector(acct.deployer.address, USDC, await eip3009("agent", `0x${"22".repeat(32)}`))).not.toBeNull();
      //    Signed by the root key: a real settlement on the forked USDC contract
      expect((await send("deployer", USDC, await eip3009("eoa7702", `0x${"11".repeat(32)}`))).status).toBe("success");
      expect(await usdcBalance(recipient)).toBe(6_000_000n);
    },
    300_000
  );

  // ==========================================================================================
  // C. Real x402 payment (library client + library facilitator, real USDC settlement on the fork)
  // ==========================================================================================
  test(
    "C. real x402 payment: MCP pay-and-retry client settles real USDC, respects the ceiling, and is not charged for a non-answer",
    async () => {
      const payTo = freshAddress();
      const payer = acct.payer.address;
      await fundUsdc(payer, 5_000_000n); // 5 USDC
      const payerBefore = await usdcBalance(payer);

      // In-process facilitator from the x402 library, settling on the fork
      const relayer = wallets.relayer.extend(publicActions) as any;
      const facilitator = new x402Facilitator().register(
        "eip155:8453",
        new ExactEvmFacilitatorScheme(toFacilitatorEvmSigner({ ...relayer, address: acct.relayer.address }))
      );
      let settled = 0;
      const facilitatorClient: any = {
        verify: (p: any, r: any) => facilitator.verify(p, r),
        settle: async (p: any, r: any) => {
          const out = await facilitator.settle(p, r);
          if (out.success) settled++;
          return out;
        },
        getSupported: async () => facilitator.getSupported(),
      };

      const manager = new WatchLeaseManager({ dbPath: ":memory:" });
      const app = createApp({
        x402: { enabled: true, basePayTo: payTo, facilitatorClient, syncFacilitatorOnStart: true },
        disableRateLimit: true,
        watchManager: manager,
        attesterPrivateKey: PK.attester as Hex,
      });
      const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: (req) => app.fetch(req) });
      const baseUrl = `http://127.0.0.1:${server.port}`;

      try {
        const router = "0x2626664c2603336E57B271c5C0b26F421741e481";

        // 1. No wallet configured: the client surfaces the 402 challenge instead of a result
        const noWallet = await createRemoteCaller({ baseUrl })("/v1/address/risk", { chain: "base", address: router });
        expect(noWallet.isError).toBe(true);
        expect(noWallet.content[0]!.text).toMatch(/Payment Required/);

        // 2. Ceiling below the price: the wallet refuses to sign, nothing moves
        const stingy = await createRemoteCaller({ baseUrl, walletPrivateKey: PK.payer, maxPaymentUsdc: "0.001" })(
          "/v1/address/risk",
          { chain: "base", address: router }
        );
        expect(stingy.isError).toBe(true);
        expect(stingy.content[0]!.text).toMatch(/exceeds the 0\.001 USDC ceiling/);
        expect(await usdcBalance(payTo)).toBe(0n);

        // 3. Normal call: challenge -> sign EIP-3009 -> retry -> result, and exactly $0.005 of real USDC settles
        const call = createRemoteCaller({ baseUrl, walletPrivateKey: PK.payer, maxPaymentUsdc: "0.05" });
        const paid = await call("/v1/address/risk", { chain: "base", address: router });
        if (paid.isError) console.log("[x402 e2e] paid call failed: " + paid.content[0]!.text.replace(/\s+/g, " ").slice(0, 1500));
        expect(paid.isError).toBeUndefined();
        expect(JSON.parse(paid.content[0]!.text).verdict).toBe("SAFE");
        expect(settled).toBe(1);
        expect(await usdcBalance(payTo)).toBe(5_000n);
        expect(await usdcBalance(payer)).toBe(payerBefore - 5_000n);

        // 4. Structural non-answer: the agent still gets the report, and no USDC moves
        const waived = await call("/v1/address/risk", { chain: "solana", address: "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg" });
        expect(waived.isError).toBeUndefined();
        const report = JSON.parse(waived.content[0]!.text);
        expect(report.verdict).toBe("UNKNOWN");
        expect(report.billing.charged).toBe(false);
        expect(settled).toBe(1);
        expect(await usdcBalance(payTo)).toBe(5_000n);
      } finally {
        server.stop(true);
        manager.close();
      }
    },
    300_000
  );
});
