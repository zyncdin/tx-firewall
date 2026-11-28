import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createPublicClient, createWalletClient, http, parseAbi, parseEther, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base } from "viem/chains";
import { EVM_CHAINS } from "../src/config.ts";
import { runEvmTokenSafety, type DexScreenerPair } from "../src/engines/evm/tokenSafety.ts";
import type { TokenSafetyResponse } from "../src/types.ts";

/**
 * Labelled honeypot corpus.
 *
 * Deploys six ERC-20s with known behaviour (contracts/test/HoneypotCorpus.sol) on a LOCAL Anvil fork of Base,
 * seeds a real Uniswap V2 pool for each through the real router, and runs the production token-safety engine
 * against the fork. Five tokens are traps of different kinds; one is an honest control. The test asserts the
 * catch rate (5/5) and the false-positive rate (0/1), so a regression in honeypot detection fails the build.
 *
 * Needs `anvil` on PATH and network access to a public Base RPC for the fork, so it only runs with RUN_LIVE_TESTS=1.
 * Nothing here touches a live network: every transaction is sent to the local fork with Anvil's public dev key.
 */
const RUN_LIVE = process.env.RUN_LIVE_TESTS === "1";
const liveDescribe = RUN_LIVE ? describe : describe.skip;

const ANVIL_PK_0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as Hex; // Anvil dev key (public)
const FORK_RPCS = ["https://base-rpc.publicnode.com", "https://mainnet.base.org", "https://base.drpc.org"];

const UNISWAP_V2_ROUTER = EVM_CHAINS.base.routers.uniswapV2!;
const WETH = EVM_CHAINS.base.weth;

const ROUTER_ABI = parseAbi([
  "function factory() view returns (address)",
  "function addLiquidityETH(address token, uint256 amountTokenDesired, uint256 amountTokenMin, uint256 amountETHMin, address to, uint256 deadline) payable returns (uint256, uint256, uint256)",
]);
const FACTORY_ABI = parseAbi(["function getPair(address a, address b) view returns (address)"]);
const TOKEN_ABI = parseAbi([
  "function approve(address spender, uint256 amount) returns (bool)",
  "function setPair(address pair)",
]);

interface CorpusCase {
  mode: number;
  label: string;
  isTrap: boolean;
  /** Flag the engine must raise for this trap */
  expectFlag?: string;
}

const CORPUS: CorpusCase[] = [
  { mode: 0, label: "honest control token", isTrap: false },
  { mode: 1, label: "sell blocked (classic honeypot)", isTrap: true, expectFlag: "HONEYPOT_CANNOT_SELL" },
  { mode: 2, label: "buyer blacklisted on purchase", isTrap: true, expectFlag: "HONEYPOT_CANNOT_SELL" },
  { mode: 3, label: "90% sell tax", isTrap: true, expectFlag: "EXTREME_TRANSFER_TAX_OR_LOSS" },
  { mode: 4, label: "100% buy tax (buyer receives nothing)", isTrap: true, expectFlag: "HUNDRED_PERCENT_BUY_TAX_OR_DRAIN" },
  { mode: 5, label: "sell only works in the buy block", isTrap: true, expectFlag: "HONEYPOT_CANNOT_SELL" },
  { mode: 6, label: "sell limit far below any real position", isTrap: true, expectFlag: "HONEYPOT_CANNOT_SELL" },
];

/** Honest but taxed: must stay tradable and be reported as taxed (WARN), never blocked and never called clean. */
const TAXED_MODE = 7;

async function rpcReady(url: string): Promise<boolean> {
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      signal: AbortSignal.timeout(3000),
    });
    return res.ok && ((await res.json()) as { result?: string }).result === "0x2105";
  } catch {
    return false;
  }
}

liveDescribe("Honeypot corpus — labelled traps on a local Base fork", () => {
  let anvilProc: ReturnType<typeof Bun.spawn> | null = null;
  let anvilUrl = "";
  const savedRpcs = [...EVM_CHAINS.base.rpcs];
  const deployed = new Map<number, Address>();
  let decoyToken: Address | null = null;
  /** Stands in for the token's main pool on a DEX the simulator cannot trade (e.g. Uniswap V4) */
  const DECOY_MAIN_POOL = "0x00000000000000000000000000000000dec0de01" as Address;

  beforeAll(async () => {
    const port = 19545 + Math.floor(Math.random() * 1000);
    anvilUrl = `http://127.0.0.1:${port}`;

    let started = false;
    for (const forkUrl of FORK_RPCS) {
      anvilProc = Bun.spawn(["anvil", "--fork-url", forkUrl, "--port", String(port), "--silent"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      const deadline = Date.now() + 25_000;
      while (Date.now() < deadline) {
        if (await rpcReady(anvilUrl)) {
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

    const account = privateKeyToAccount(ANVIL_PK_0);
    const chain = { ...base, rpcUrls: { default: { http: [anvilUrl] } } };
    const transport = http(anvilUrl, { timeout: 60_000 });
    const pub = createPublicClient({ chain, transport, cacheTime: 0 });
    const wallet = createWalletClient({ account, chain, transport });

    const artifact = JSON.parse(
      readFileSync(resolve(import.meta.dir, "..", "contracts", "out", "HoneypotCorpus.sol", "CorpusToken.json"), "utf8")
    ) as { abi: readonly unknown[]; bytecode: { object: Hex } };

    const factory = await pub.readContract({ address: UNISWAP_V2_ROUTER, abi: ROUTER_ABI, functionName: "factory" });
    const farFuture = BigInt(Math.floor(Date.now() / 1000) + 86_400 * 365);

    for (const c of [...CORPUS, { mode: TAXED_MODE, label: "honest 5% buy/sell tax", isTrap: false }, { mode: 1, label: "decoy pool (trap keyed elsewhere)", isTrap: true, decoy: true }] as Array<CorpusCase & { decoy?: boolean }>) {
      const token = (
        await pub.waitForTransactionReceipt({
          hash: await wallet.deployContract({
            abi: artifact.abi as any,
            bytecode: artifact.bytecode.object,
            args: [c.mode, `Corpus ${c.label}`],
          }),
        })
      ).contractAddress!;

      await pub.waitForTransactionReceipt({
        hash: await wallet.writeContract({ address: token, abi: TOKEN_ABI, functionName: "approve", args: [UNISWAP_V2_ROUTER, 2n ** 256n - 1n] }),
      });
      // Real Uniswap V2 pool: 5 ETH against 500,000 tokens
      await pub.waitForTransactionReceipt({
        hash: await wallet.writeContract({
          address: UNISWAP_V2_ROUTER,
          abi: ROUTER_ABI,
          functionName: "addLiquidityETH",
          args: [token, parseEther("500000"), 0n, 0n, account.address, farFuture],
          value: parseEther("5"),
        }),
      });
      const pair = await pub.readContract({ address: factory, abi: FACTORY_ABI, functionName: "getPair", args: [token, WETH] });
      expect(pair).not.toBe("0x0000000000000000000000000000000000000000");
      if (c.decoy) {
        // Decoy setup: the trap is keyed to the token's REAL main pool (on a DEX the simulator cannot trade),
        // while this Uniswap V2 pool is left untouched so that a simulator falling back to it sees a clean sell.
        await pub.waitForTransactionReceipt({
          hash: await wallet.writeContract({ address: token, abi: TOKEN_ABI, functionName: "setPair", args: [DECOY_MAIN_POOL] }),
        });
        decoyToken = token;
        continue;
      }
      // Arm the trap only after liquidity exists, as real deployers do
      await pub.waitForTransactionReceipt({
        hash: await wallet.writeContract({ address: token, abi: TOKEN_ABI, functionName: "setPair", args: [pair] }),
      });
      deployed.set(c.mode, token);
    }

    // Point the production engine at the local fork for the duration of this suite
    EVM_CHAINS.base.rpcs.splice(0, EVM_CHAINS.base.rpcs.length, anvilUrl);
  }, 240_000);

  afterAll(() => {
    EVM_CHAINS.base.rpcs.splice(0, EVM_CHAINS.base.rpcs.length, ...savedRpcs);
    if (anvilProc) {
      anvilProc.kill();
      anvilProc = null;
    }
  });

  test(
    "catches every labelled trap and does not flag the honest control",
    async () => {
      const results: Array<{ c: CorpusCase; r: TokenSafetyResponse }> = [];
      for (const c of CORPUS) {
        const r = await runEvmTokenSafety({ chain: "base", tokenAddress: deployed.get(c.mode)!, testAmountNative: "0.005" });
        results.push({ c, r });
        console.log(
          `[CORPUS] ${c.label.padEnd(40)} -> ${r.verdict.padEnd(7)} buy=${r.roundTripSim.canBuy} sell=${r.roundTripSim.canSell} lossBps=${r.roundTripSim.roundTripLossBps} via ${r.roundTripSim.method} | ${r.riskFlags.filter((f) => f.severity !== "INFO").map((f) => f.code).join(", ") || "(no risk flags)"}`
        );
      }

      const traps = results.filter((x) => x.c.isTrap);
      const caught = traps.filter((x) => x.r.verdict === "BLOCK");
      const controls = results.filter((x) => !x.c.isTrap);
      const falsePositives = controls.filter(
        (x) => x.r.verdict === "BLOCK" || x.r.riskFlags.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
      );
      console.log(`[CORPUS] catch rate ${caught.length}/${traps.length}, false positives ${falsePositives.length}/${controls.length}`);

      // Every trap: real VM execution, BLOCK verdict, and the specific flag for its mechanism
      for (const { c, r } of traps) {
        expect(r.roundTripSim.executionType).toBe("LIVE_VM_EXECUTION");
        expect(r.verdict).toBe("BLOCK");
        expect(r.riskFlags.map((f) => f.code)).toContain(c.expectFlag!);
      }

      // Honest control: buy and sell both execute with only the pool fee lost, and nothing severe is raised
      for (const { r } of controls) {
        expect(r.roundTripSim.canBuy).toBe(true);
        expect(r.roundTripSim.canSell).toBe(true);
        expect(r.roundTripSim.roundTripLossBps!).toBeLessThan(200);
      }
      expect(falsePositives).toHaveLength(0);
      expect(caught.length).toBe(traps.length);

      // The "sell only in the buy block" trap is the reason the engine sells one block later:
      // a same-block simulation would have passed it.
      // Honest-but-taxed token: tradable, flagged as taxed, not blocked and not called clean
      const taxed = await runEvmTokenSafety({ chain: "base", tokenAddress: deployed.get(TAXED_MODE)!, testAmountNative: "0.005" });
      console.log(`[CORPUS] honest 5% buy/sell tax -> ${taxed.verdict} lossBps=${taxed.roundTripSim.roundTripLossBps}`);
      expect(taxed.roundTripSim.canBuy).toBe(true);
      expect(taxed.roundTripSim.canSell).toBe(true);
      expect(taxed.roundTripSim.roundTripLossBps!).toBeGreaterThan(900);
      expect(taxed.roundTripSim.roundTripLossBps!).toBeLessThan(1300);
      expect(taxed.verdict).toBe("WARN");
      expect(taxed.riskFlags.map((f) => f.code)).toContain("HIGH_TRANSFER_TAX_OR_SLIPPAGE");

      const sameBlockTrap = results.find((x) => x.c.mode === 5)!.r;
      expect(sameBlockTrap.roundTripSim.canBuy).toBe(true);
      expect(sameBlockTrap.roundTripSim.canSell).toBe(false);
      expect(sameBlockTrap.roundTripSim.blockSell!).toBeGreaterThan(sameBlockTrap.roundTripSim.blockBuy!);
    },
    300_000
  );

  test(
    "decoy pool: a clean round trip in a side pool is NOT reported as SAFE when the main pool could not be simulated",
    async () => {
      expect(decoyToken).not.toBeNull();
      // What the indexer would report: the token's liquidity sits in a pool on a DEX the simulator cannot trade.
      const mainPoolOnUnsupportedDex: DexScreenerPair = {
        chainId: "base",
        dexId: "uniswap",
        labels: ["v4"],
        pairAddress: DECOY_MAIN_POOL,
        baseToken: { address: decoyToken! },
        quoteToken: { address: WETH, symbol: "WETH" },
        liquidity: { usd: 250_000 },
      };

      const r = await runEvmTokenSafety(
        { chain: "base", tokenAddress: decoyToken!, testAmountNative: "0.005" },
        { rankedPairsOverride: [mainPoolOnUnsupportedDex] }
      );
      console.log(
        `[CORPUS] decoy pool -> ${r.verdict} buy=${r.roundTripSim.canBuy} sell=${r.roundTripSim.canSell} via ${r.roundTripSim.method} mainPoolVerified=${r.roundTripSim.mainPoolVerified}`
      );

      // The side pool really does let the simulator buy and sell (that is the whole point of the decoy)...
      expect(r.roundTripSim.canBuy).toBe(true);
      expect(r.roundTripSim.canSell).toBe(true);
      expect(r.roundTripSim.viaFallbackRoute).toBe(true);
      // ...so the engine must not vouch for the token: the pool people actually trade was never tested.
      expect(r.roundTripSim.mainPoolVerified).toBe(false);
      expect(r.coverage.complete).toBe(false);
      expect(r.verdict).not.toBe("SAFE");
      expect(r.riskFlags.map((f) => f.code)).toContain("MAIN_POOL_NOT_SIMULATED");
      expect(r.coverage.checksSkipped.map((c) => c.check)).toContain("evm_main_pool_roundtrip");

      // Control: the same token with no indexed main pool elsewhere is judged on the pool that exists
      const alone = await runEvmTokenSafety(
        { chain: "base", tokenAddress: decoyToken!, testAmountNative: "0.005" },
        { rankedPairsOverride: [] }
      );
      expect(alone.roundTripSim.mainPoolVerified).toBe(true);
    },
    300_000
  );
});
