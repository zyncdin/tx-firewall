import {
  decodeFunctionResult,
  encodeFunctionData,
  parseAbi,
  parseEther,
  type Hex,
} from "viem";
import { APP_CONFIG, CANONICAL_ASSETS, EVM_CHAINS, type EvmChain } from "../../config.ts";
import { checkEvmTokenIntel } from "../../services/threatIntel.ts";
import {
  computeVerdict,
  type CoverageReport,
  type RiskFlag,
  type TokenSafetyResponse,
} from "../../types.ts";
import {
  analyzeEvmBytecode,
  decodeRevertData,
  ethCallRaw,
  ethGetCode,
  ethSimulateV1,
  evmRpcCall,
  resolveEvmProxy,
  toHexQty,
} from "./rpc.ts";

const TEST_TRADER = "0x000000000000000000000000000000000000f12e" as `0x${string}`;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

const ERC20_META_ABI = parseAbi([
  "function symbol() view returns (string)",
  "function name() view returns (string)",
  "function decimals() view returns (uint8)",
  "function totalSupply() view returns (uint256)",
  "function balanceOf(address) view returns (uint256)",
  "function approve(address spender, uint256 amount) returns (bool)",
  "function owner() view returns (address)",
  "function getOwner() view returns (address)",
]);

const WETH_ABI = parseAbi([
  "function deposit() payable",
  "function approve(address spender, uint256 amount) returns (bool)",
  "function balanceOf(address) view returns (uint256)",
]);

const UNISWAP_V2_ROUTER_ABI = parseAbi([
  "function swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline)",
]);

const CAMELOT_V2_ROUTER_ABI = parseAbi([
  "function swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256 amountIn, uint256 amountOutMin, address[] path, address to, address referrer, uint256 deadline)",
]);

const UNISWAP_V3_ROUTER_ABI = parseAbi([
  "function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96)) payable returns (uint256 amountOut)",
]);

const PANCAKE_V3_ROUTER_ABI = parseAbi([
  "function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 deadline, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96)) payable returns (uint256 amountOut)",
]);

const SLIPSTREAM_ROUTER_ABI = parseAbi([
  "function exactInputSingle((address tokenIn, address tokenOut, int24 tickSpacing, address recipient, uint256 deadline, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96)) payable returns (uint256 amountOut)",
]);

const UNISWAP_V3_POOL_ABI = parseAbi([
  "function fee() view returns (uint24)",
  "function tickSpacing() view returns (int24)",
]);

const SOLIDLY_V2_ROUTER_ABI = parseAbi([
  "function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline) returns (uint256[] amounts)",
]);

export interface DexScreenerPair {
  chainId: string;
  dexId: string;
  labels?: string[];
  pairAddress: string;
  baseToken: { address: string; name?: string; symbol?: string };
  quoteToken: { address: string; name?: string; symbol?: string };
  priceUsd?: string;
  liquidity?: { usd?: number };
  volume?: { h24?: number };
}

// Short 30s pool-discovery cache reduces DexScreener flakiness without caching security verdicts
const PAIR_CACHE = new Map<string, { expiresAt: number; pairs: DexScreenerPair[] }>();
/** How many of the token's pools (by liquidity) are considered when looking for one the simulator can trade */
const MAX_RANKED_POOLS = 10;
const PAIR_CACHE_TTL_MS = 30_000;

/** The token's pools ranked by liquidity (WETH / USDC quotes preferred); index 0 is the main pool. */
async function fetchRankedDexPairs(chain: EvmChain, tokenAddress: string): Promise<DexScreenerPair[]> {
  const tokenLower = tokenAddress.toLowerCase();
  const key = `${chain}:${tokenLower}`;
  const cached = PAIR_CACHE.get(key);
  if (cached && cached.expiresAt > Date.now()) return cached.pairs;

  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetch(`https://api.dexscreener.com/latest/dex/tokens/${tokenAddress}`, {
        signal: AbortSignal.timeout(Math.min(APP_CONFIG.simTimeoutMs, 3500)),
      });
      if (!res.ok) continue;
      const json = (await res.json()) as { pairs?: DexScreenerPair[] };
      const pairs = (json.pairs ?? []).filter(
        (p) => p.chainId.toLowerCase() === chain && p.baseToken.address.toLowerCase() === tokenLower
      );
      if (pairs.length === 0) {
        PAIR_CACHE.set(key, { expiresAt: Date.now() + PAIR_CACHE_TTL_MS, pairs: [] });
        return [];
      }

      const cfg = EVM_CHAINS[chain];
      const wethLower = cfg.weth.toLowerCase();
      const usdcLower = cfg.usdc.toLowerCase();

      pairs.sort((a, b) => {
        const aQuoteBonus =
          a.quoteToken.address.toLowerCase() === wethLower ? 2.5 :
          a.quoteToken.address.toLowerCase() === usdcLower ? 1.5 : 1;
        const bQuoteBonus =
          b.quoteToken.address.toLowerCase() === wethLower ? 2.5 :
          b.quoteToken.address.toLowerCase() === usdcLower ? 1.5 : 1;
        return (b.liquidity?.usd ?? 0) * bQuoteBonus - (a.liquidity?.usd ?? 0) * aQuoteBonus;
      });

      const ranked = pairs.slice(0, MAX_RANKED_POOLS);
      PAIR_CACHE.set(key, { expiresAt: Date.now() + PAIR_CACHE_TTL_MS, pairs: ranked });
      return ranked;
    } catch {
      // retry once on transient network drop
    }
  }
  return [];
}

async function fetchBestDexPair(chain: EvmChain, tokenAddress: string): Promise<DexScreenerPair | null> {
  return (await fetchRankedDexPairs(chain, tokenAddress))[0] ?? null;
}

async function readErc20String(chain: EvmChain, token: string, fn: "symbol" | "name"): Promise<string | undefined> {
  const raw = await ethCallRaw(chain, token, encodeFunctionData({ abi: ERC20_META_ABI, functionName: fn }));
  if (!raw || raw === "0x") return undefined;
  try {
    return decodeFunctionResult({ abi: ERC20_META_ABI, functionName: fn, data: raw }) as string;
  } catch {
    if (raw.length === 66) {
      const buf = Buffer.from(raw.slice(2), "hex");
      const str = buf.toString("utf8").replace(/\0/g, "").trim();
      return str || undefined;
    }
    return undefined;
  }
}

async function readErc20Owner(chain: EvmChain, token: string): Promise<string | null> {
  for (const fn of ["owner", "getOwner"] as const) {
    const raw = await ethCallRaw(chain, token, encodeFunctionData({ abi: ERC20_META_ABI, functionName: fn }));
    if (raw && raw.length >= 66) {
      try {
        const addr = decodeFunctionResult({ abi: ERC20_META_ABI, functionName: fn, data: raw }) as string;
        if (addr && /^0x[0-9a-fA-F]{40}$/.test(addr)) return addr;
      } catch {
        // continue
      }
    }
  }
  return null;
}

type SwapStrategy =
  | { kind: "UNISWAP_V3"; router: `0x${string}`; fee: number }
  | { kind: "PANCAKE_V3"; router: `0x${string}`; fee: number }
  | { kind: "AERODROME_SLIPSTREAM"; router: `0x${string}`; tickSpacing: number }
  | { kind: "UNISWAP_V2"; router: `0x${string}`; path: `0x${string}`[] }
  | { kind: "CAMELOT_V2"; router: `0x${string}`; path: `0x${string}`[] }
  | { kind: "SOLIDLY_V2"; router: `0x${string}`; factory: `0x${string}`; stable: boolean; label: string };

async function buildCandidateStrategies(
  chain: EvmChain,
  tokenAddress: `0x${string}`,
  pair: DexScreenerPair | null
): Promise<SwapStrategy[] & { matchedCount: number }> {
  const cfg = EVM_CHAINS[chain];
  const weth = cfg.weth;
  const usdc = cfg.usdc;
  const strategies: SwapStrategy[] = [];

  if (pair) {
    const dex = pair.dexId.toLowerCase();
    const labels = (pair.labels ?? []).map((l) => l.toLowerCase());
    const quoteLower = pair.quoteToken.address.toLowerCase();
    const isDirectWeth = quoteLower === weth.toLowerCase();
    const isUsdc = quoteLower === usdc.toLowerCase();

    if (dex.includes("aerodrome") && (labels.includes("slipstream") || labels.includes("cl")) && cfg.routers.aerodromeSlipstream && isDirectWeth) {
      const tsRaw = await ethCallRaw(
        chain,
        pair.pairAddress,
        encodeFunctionData({ abi: UNISWAP_V3_POOL_ABI, functionName: "tickSpacing" })
      );
      const tickSpacing = tsRaw && tsRaw !== "0x" ? Number(BigInt.asIntN(24, BigInt(tsRaw))) : 100;
      strategies.push({ kind: "AERODROME_SLIPSTREAM", router: cfg.routers.aerodromeSlipstream, tickSpacing });
    }

    if (dex.includes("aerodrome") && !labels.includes("slipstream") && !labels.includes("cl") && cfg.routers.aerodromeV2 && cfg.routers.aerodromeV2Factory && isDirectWeth) {
      strategies.push({
        kind: "SOLIDLY_V2",
        router: cfg.routers.aerodromeV2,
        factory: cfg.routers.aerodromeV2Factory,
        stable: labels.includes("stable"),
        label: "AERODROME_V2",
      });
    }

    if (dex.includes("velodrome") && cfg.routers.velodromeV2 && cfg.routers.velodromeV2Factory && isDirectWeth) {
      strategies.push({
        kind: "SOLIDLY_V2",
        router: cfg.routers.velodromeV2,
        factory: cfg.routers.velodromeV2Factory,
        stable: labels.includes("stable"),
        label: "VELODROME_V2",
      });
    }

    if (dex.includes("pancake") && labels.includes("v3") && cfg.routers.pancakeV3 && isDirectWeth) {
      const feeRaw = await ethCallRaw(
        chain,
        pair.pairAddress,
        encodeFunctionData({ abi: UNISWAP_V3_POOL_ABI, functionName: "fee" })
      );
      const fee = feeRaw && feeRaw !== "0x" ? Number(BigInt(feeRaw)) : 2500;
      strategies.push({ kind: "PANCAKE_V3", router: cfg.routers.pancakeV3, fee });
    }

    if (dex.includes("pancake") && labels.includes("v2") && cfg.routers.pancakeV2) {
      if (isDirectWeth) strategies.push({ kind: "UNISWAP_V2", router: cfg.routers.pancakeV2, path: [weth, tokenAddress] });
      else if (isUsdc) strategies.push({ kind: "UNISWAP_V2", router: cfg.routers.pancakeV2, path: [weth, usdc, tokenAddress] });
    }

    if (dex.includes("camelot") && cfg.routers.camelotV2 && isDirectWeth) {
      strategies.push({ kind: "CAMELOT_V2", router: cfg.routers.camelotV2, path: [weth, tokenAddress] });
    }

    if (dex.includes("uniswap") && (labels.includes("v3") || labels.includes("v3-like")) && cfg.routers.uniswapV3 && isDirectWeth) {
      const feeRaw = await ethCallRaw(
        chain,
        pair.pairAddress,
        encodeFunctionData({ abi: UNISWAP_V3_POOL_ABI, functionName: "fee" })
      );
      const fee = feeRaw && feeRaw !== "0x" ? Number(BigInt(feeRaw)) : 3000;
      strategies.push({ kind: "UNISWAP_V3", router: cfg.routers.uniswapV3, fee });
    }

    if (dex.includes("uniswap") && labels.includes("v2") && cfg.routers.uniswapV2) {
      if (isDirectWeth) strategies.push({ kind: "UNISWAP_V2", router: cfg.routers.uniswapV2, path: [weth, tokenAddress] });
      else if (isUsdc) strategies.push({ kind: "UNISWAP_V2", router: cfg.routers.uniswapV2, path: [weth, usdc, tokenAddress] });
    }
  }

  // Everything above was derived from the indexer's main pool; everything below is a generic fallback ladder
  const matchedCount = strategies.length;

  // Fallback ladder across canonical V3 fee tiers + V2 + Solidly
  if (cfg.routers.uniswapV3) {
    for (const fee of [3000, 500, 10000, 100]) {
      if (!strategies.some((s) => s.kind === "UNISWAP_V3" && s.fee === fee)) {
        strategies.push({ kind: "UNISWAP_V3", router: cfg.routers.uniswapV3, fee });
      }
    }
  }
  if (cfg.routers.uniswapV2 && !strategies.some((s) => s.kind === "UNISWAP_V2" && s.router === cfg.routers.uniswapV2)) {
    strategies.push({ kind: "UNISWAP_V2", router: cfg.routers.uniswapV2, path: [weth, tokenAddress] });
  }
  if (cfg.routers.aerodromeV2 && cfg.routers.aerodromeV2Factory && !strategies.some((s) => s.kind === "SOLIDLY_V2")) {
    strategies.push({
      kind: "SOLIDLY_V2",
      router: cfg.routers.aerodromeV2,
      factory: cfg.routers.aerodromeV2Factory,
      stable: false,
      label: "AERODROME_V2",
    });
  }
  if (cfg.routers.velodromeV2 && cfg.routers.velodromeV2Factory && !strategies.some((s) => s.kind === "SOLIDLY_V2")) {
    strategies.push({
      kind: "SOLIDLY_V2",
      router: cfg.routers.velodromeV2,
      factory: cfg.routers.velodromeV2Factory,
      stable: false,
      label: "VELODROME_V2",
    });
  }

  return Object.assign(strategies, { matchedCount });
}

interface RankedStrategy {
  strategy: SwapStrategy;
  /** Indexed pool this route was derived from; null for the generic fallback ladder */
  source: DexScreenerPair | null;
}

/**
 * Routes to try, in order: one per indexed pool the simulator can trade (largest pool first), then a generic
 * fallback ladder. Trying the token's real pools first matters because a trap is usually keyed to the pool people
 * actually use; a result from some other pool says little about it.
 */
async function buildRankedStrategies(
  chain: EvmChain,
  tokenAddress: `0x${string}`,
  pairs: DexScreenerPair[]
): Promise<RankedStrategy[]> {
  const out: RankedStrategy[] = [];
  const seen = new Set<string>();
  const add = (strategy: SwapStrategy, source: DexScreenerPair | null) => {
    const key = JSON.stringify(strategy);
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ strategy, source });
  };
  for (const pair of pairs) {
    const built = await buildCandidateStrategies(chain, tokenAddress, pair);
    built.slice(0, built.matchedCount).forEach((s) => add(s, pair));
  }
  (await buildCandidateStrategies(chain, tokenAddress, null)).forEach((s) => add(s, null));
  return out;
}

/**
 * A simulated pool counts as representative of where the token really trades when it is an indexed pool holding at
 * least this share of the main pool's liquidity, OR at least this much liquidity in absolute terms. A decoy pool
 * has to be cheap to be worth setting up, so a pool with real depth is not a plausible decoy.
 */
const MAIN_POOL_MIN_LIQUIDITY_SHARE = 0.2;
const REPRESENTATIVE_POOL_MIN_LIQUIDITY_USD = 25_000;
const MAX_ROUTE_ATTEMPTS = 10;

/**
 * Both halves of the round trip (measure the buy, then buy+sell) must run on the SAME base block. If they ran on
 * two different "latest" blocks, a trade landing in between could change how many tokens the buy yields, and the
 * sell (sized from the first run) would then fail for reasons unrelated to the token — a false honeypot verdict.
 */
async function pinBaseBlock(chain: EvmChain): Promise<{ tag: string }> {
  try {
    const { result } = await evmRpcCall<Hex>(chain, "eth_blockNumber", []);
    if (/^0x[0-9a-fA-F]+$/.test(result)) return { tag: result };
  } catch {
    // fall through
  }
  return { tag: "latest" };
}

async function simulatePinned(
  chain: EvmChain,
  payload: Parameters<typeof ethSimulateV1>[1],
  pin: { tag: string }
) {
  if (pin.tag !== "latest") {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        return await ethSimulateV1(chain, payload, undefined, pin.tag);
      } catch {
        // a lagging node may not have this block yet: retry once, then degrade to "latest" for the rest of the run
      }
    }
    pin.tag = "latest";
  }
  return ethSimulateV1(chain, payload, undefined, "latest");
}

function encodeSwap(
  strategy: SwapStrategy,
  tokenIn: `0x${string}`,
  tokenOut: `0x${string}`,
  amountIn: bigint,
  deadline: bigint,
  isSell: boolean
): { to: `0x${string}`; data: Hex } {
  if (strategy.kind === "UNISWAP_V3") {
    return {
      to: strategy.router,
      data: encodeFunctionData({
        abi: UNISWAP_V3_ROUTER_ABI,
        functionName: "exactInputSingle",
        args: [
          {
            tokenIn,
            tokenOut,
            fee: strategy.fee,
            recipient: TEST_TRADER,
            amountIn,
            amountOutMinimum: 0n,
            sqrtPriceLimitX96: 0n,
          },
        ],
      }),
    };
  }
  if (strategy.kind === "PANCAKE_V3") {
    return {
      to: strategy.router,
      data: encodeFunctionData({
        abi: PANCAKE_V3_ROUTER_ABI,
        functionName: "exactInputSingle",
        args: [
          {
            tokenIn,
            tokenOut,
            fee: strategy.fee,
            recipient: TEST_TRADER,
            deadline,
            amountIn,
            amountOutMinimum: 0n,
            sqrtPriceLimitX96: 0n,
          },
        ],
      }),
    };
  }
  if (strategy.kind === "AERODROME_SLIPSTREAM") {
    return {
      to: strategy.router,
      data: encodeFunctionData({
        abi: SLIPSTREAM_ROUTER_ABI,
        functionName: "exactInputSingle",
        args: [
          {
            tokenIn,
            tokenOut,
            tickSpacing: strategy.tickSpacing,
            recipient: TEST_TRADER,
            deadline,
            amountIn,
            amountOutMinimum: 0n,
            sqrtPriceLimitX96: 0n,
          },
        ],
      }),
    };
  }
  if (strategy.kind === "SOLIDLY_V2") {
    return {
      to: strategy.router,
      data: encodeFunctionData({
        abi: SOLIDLY_V2_ROUTER_ABI,
        functionName: "swapExactTokensForTokens",
        args: [
          amountIn,
          0n,
          [{ from: tokenIn, to: tokenOut, stable: strategy.stable, factory: strategy.factory }],
          TEST_TRADER,
          deadline,
        ],
      }),
    };
  }
  if (strategy.kind === "CAMELOT_V2") {
    const path = isSell ? [...strategy.path].reverse() : strategy.path;
    return {
      to: strategy.router,
      data: encodeFunctionData({
        abi: CAMELOT_V2_ROUTER_ABI,
        functionName: "swapExactTokensForTokensSupportingFeeOnTransferTokens",
        args: [amountIn, 0n, path, TEST_TRADER, ZERO_ADDRESS as `0x${string}`, deadline],
      }),
    };
  }
  const path = isSell ? [...strategy.path].reverse() : strategy.path;
  return {
    to: strategy.router,
    data: encodeFunctionData({
      abi: UNISWAP_V2_ROUTER_ABI,
      functionName: "swapExactTokensForTokensSupportingFeeOnTransferTokens",
      args: [amountIn, 0n, path, TEST_TRADER, deadline],
    }),
  };
}

function strategyLabel(s: SwapStrategy): string {
  return s.kind === "SOLIDLY_V2" ? s.label : s.kind;
}

async function runMultiBlockRoundTrip(
  chain: EvmChain,
  token: `0x${string}`,
  strategy: SwapStrategy,
  testBuyWei: bigint
): Promise<TokenSafetyResponse["roundTripSim"]> {
  const cfg = EVM_CHAINS[chain];
  const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
  const traderEthOverride = toHexQty(testBuyWei + parseEther("1"));
  const pin = await pinBaseBlock(chain);

  const depositData = encodeFunctionData({ abi: WETH_ABI, functionName: "deposit" });
  const approveWethData = encodeFunctionData({
    abi: WETH_ABI,
    functionName: "approve",
    args: [strategy.router, testBuyWei],
  });
  const buyCall = encodeSwap(strategy, cfg.weth, token, testBuyWei, deadline, false);
  const tokenBalData = encodeFunctionData({
    abi: ERC20_META_ABI,
    functionName: "balanceOf",
    args: [TEST_TRADER],
  });

  const step1 = await simulatePinned(chain, {
    blockStateCalls: [
      {
        stateOverrides: { [TEST_TRADER]: { balance: traderEthOverride } },
        calls: [
          { from: TEST_TRADER, to: cfg.weth, data: depositData, value: toHexQty(testBuyWei) },
          { from: TEST_TRADER, to: cfg.weth, data: approveWethData },
          { from: TEST_TRADER, to: buyCall.to, data: buyCall.data, gas: toHexQty(APP_CONFIG.evmMaxGas) },
          { from: TEST_TRADER, to: token, data: tokenBalData },
        ],
      },
    ],
    traceTransfers: false,
    validation: false,
  }, pin);

  const b0 = step1.blocks[0];
  const buyRes = b0?.calls?.[2];
  const balRes = b0?.calls?.[3];
  const blockBuy = b0?.number ? Number(BigInt(b0.number)) : undefined;

  if (!buyRes || buyRes.status !== "0x1") {
    return {
      attempted: true,
      executionType: "LIVE_VM_EXECUTION",
      method: `eth_simulateV1(${strategyLabel(strategy)})`,
      canBuy: false,
      canSell: null,
      roundTripLossBps: null,
      estimatedBuyTaxBps: null,
      estimatedSellTaxBps: null,
      buyError: decodeRevertData(buyRes?.error?.data ?? buyRes?.returnData, buyRes?.error?.message),
      blockBuy,
    };
  }

  const tokensReceived =
    balRes?.status === "0x1" && balRes.returnData && balRes.returnData !== "0x"
      ? BigInt(balRes.returnData.slice(0, 66))
      : 0n;

  if (tokensReceived <= 0n) {
    return {
      attempted: true,
      executionType: "LIVE_VM_EXECUTION",
      method: `eth_simulateV1(${strategyLabel(strategy)})`,
      canBuy: false,
      canSell: false,
      roundTripLossBps: 10000,
      estimatedBuyTaxBps: 10000,
      estimatedSellTaxBps: null,
      buyError: "Buy succeeded on router but 0 tokens received by buyer (100% buy tax or drain)",
      blockBuy,
    };
  }

  // Block N: Buy -> Block N+1: Approve + Sell (avoids false positives on same-block anti-MEV guards)
  const approveTokenData = encodeFunctionData({
    abi: ERC20_META_ABI,
    functionName: "approve",
    args: [strategy.router, tokensReceived],
  });
  const sellCall = encodeSwap(strategy, token, cfg.weth, tokensReceived, deadline, true);
  const wethBalData = encodeFunctionData({
    abi: WETH_ABI,
    functionName: "balanceOf",
    args: [TEST_TRADER],
  });

  const step2 = await simulatePinned(chain, {
    blockStateCalls: [
      {
        stateOverrides: { [TEST_TRADER]: { balance: traderEthOverride } },
        calls: [
          { from: TEST_TRADER, to: cfg.weth, data: depositData, value: toHexQty(testBuyWei) },
          { from: TEST_TRADER, to: cfg.weth, data: approveWethData },
          { from: TEST_TRADER, to: buyCall.to, data: buyCall.data, gas: toHexQty(APP_CONFIG.evmMaxGas) },
        ],
      },
      {
        calls: [
          { from: TEST_TRADER, to: token, data: approveTokenData },
          { from: TEST_TRADER, to: sellCall.to, data: sellCall.data, gas: toHexQty(APP_CONFIG.evmMaxGas) },
          { from: TEST_TRADER, to: cfg.weth, data: wethBalData },
        ],
      },
    ],
    traceTransfers: false,
    validation: false,
  }, pin);

  const b1 = step2.blocks[1];
  const approveRes = b1?.calls?.[0];
  const sellRes = b1?.calls?.[1];
  const wethRes = b1?.calls?.[2];
  const blockSell = b1?.number ? Number(BigInt(b1.number)) : undefined;

  if (!approveRes || approveRes.status !== "0x1") {
    return {
      attempted: true,
      executionType: "LIVE_VM_EXECUTION",
      method: `eth_simulateV1(${strategyLabel(strategy)}, N->N+1)`,
      canBuy: true,
      canSell: false,
      roundTripLossBps: 10000,
      estimatedBuyTaxBps: null,
      estimatedSellTaxBps: 10000,
      sellError: `Token approve reverted: ${decodeRevertData(approveRes?.error?.data ?? approveRes?.returnData, approveRes?.error?.message)}`,
      blockBuy,
      blockSell,
    };
  }

  if (!sellRes || sellRes.status !== "0x1") {
    return {
      attempted: true,
      executionType: "LIVE_VM_EXECUTION",
      method: `eth_simulateV1(${strategyLabel(strategy)}, N->N+1)`,
      canBuy: true,
      canSell: false,
      roundTripLossBps: 10000,
      estimatedBuyTaxBps: null,
      estimatedSellTaxBps: 10000,
      sellError: decodeRevertData(sellRes?.error?.data ?? sellRes?.returnData, sellRes?.error?.message),
      blockBuy,
      blockSell,
    };
  }

  const wethReturned =
    wethRes?.status === "0x1" && wethRes.returnData && wethRes.returnData !== "0x"
      ? BigInt(wethRes.returnData.slice(0, 66))
      : 0n;

  const lossBps =
    wethReturned >= testBuyWei ? 0 : Number(((testBuyWei - wethReturned) * 10000n) / testBuyWei);

  const expectedDexFeeBps =
    strategy.kind === "UNISWAP_V3" || strategy.kind === "PANCAKE_V3"
      ? Math.round((strategy.fee / 100) * 2)
      : 60;
  const excessTaxBps = Math.max(0, lossBps - expectedDexFeeBps);

  return {
    attempted: true,
    executionType: "LIVE_VM_EXECUTION",
    method: `eth_simulateV1(${strategyLabel(strategy)}, N->N+1)`,
    canBuy: true,
    canSell: wethReturned > 0n,
    roundTripLossBps: lossBps,
    estimatedBuyTaxBps: null,
    estimatedSellTaxBps: excessTaxBps,
    blockBuy,
    blockSell,
  };
}

export async function runEvmTokenSafety(
  params: {
    chain: EvmChain;
    tokenAddress: string;
    testAmountNative?: string;
  },
  internalOpts?: {
    /** Strictly internal (tests): stands in for the indexer's pool ranking, e.g. on a local fork with no indexer */
    rankedPairsOverride?: DexScreenerPair[];
  }
): Promise<TokenSafetyResponse> {
  const lookupRankedPairs = (): Promise<DexScreenerPair[]> =>
    internalOpts?.rankedPairsOverride
      ? Promise.resolve(internalOpts.rankedPairsOverride)
      : fetchRankedDexPairs(params.chain, params.tokenAddress);
  const startedAt = performance.now();
  const token = params.tokenAddress as `0x${string}`;
  const riskFlags: RiskFlag[] = [];
  const checksExecuted: string[] = [];
  const checksSkipped: CoverageReport["checksSkipped"] = [];

  const [code, symbol, name, decimalsRaw, totalSupplyRaw, balCheckRaw, owner, pair, tokenThreat] = await Promise.all([
    ethGetCode(params.chain, token),
    readErc20String(params.chain, token, "symbol"),
    readErc20String(params.chain, token, "name"),
    ethCallRaw(params.chain, token, encodeFunctionData({ abi: ERC20_META_ABI, functionName: "decimals" })),
    ethCallRaw(params.chain, token, encodeFunctionData({ abi: ERC20_META_ABI, functionName: "totalSupply" })),
    ethCallRaw(params.chain, token, encodeFunctionData({ abi: ERC20_META_ABI, functionName: "balanceOf", args: [TEST_TRADER] })),
    readErc20Owner(params.chain, token),
    lookupRankedPairs().then((ranked) => ranked[0] ?? null),
    checkEvmTokenIntel(params.chain, token),
  ]);

  checksExecuted.push("evm_bytecode", "erc20_interface_probe", "ofac_local_threat_registry");
  if (tokenThreat.liveChecked) checksExecuted.push("goplus_token_security");
  else checksSkipped.push({ check: "goplus_token_security", reason: tokenThreat.liveError ?? "unavailable", supplemental: true });
  riskFlags.push(...tokenThreat.flags);

  const isContract = code !== "0x" && code.length > 2;
  if (!isContract) {
    riskFlags.push({
      code: "TOKEN_NOT_A_CONTRACT",
      severity: "CRITICAL",
      message: `No bytecode deployed at ${token} on ${params.chain}`,
    });
    const coverage: CoverageReport = { complete: true, checksExecuted, checksSkipped };
    const { verdict, riskScore } = computeVerdict(riskFlags, coverage);
    return {
      verdict,
      riskScore,
      vm: "EVM",
      chain: params.chain,
      coverage,
      token: { address: token, standard: "NONE" },
      market: {},
      roundTripSim: {
        attempted: false,
        executionType: "SKIPPED",
        method: "skipped",
        canBuy: false,
        canSell: false,
        roundTripLossBps: null,
        estimatedBuyTaxBps: null,
        estimatedSellTaxBps: null,
      },
      authorityAndCode: { isContract: false },
      riskFlags,
      simulatedAt: new Date().toISOString(),
      latencyMs: Math.round(performance.now() - startedAt),
    };
  }

  // Strict ERC-20 interface verification (rejects non-token utility contracts like Multicall3 / SwapRouter02!)
  const hasDecimals = Boolean(decimalsRaw && decimalsRaw !== "0x" && decimalsRaw.length >= 66);
  const hasTotalSupply = Boolean(totalSupplyRaw && totalSupplyRaw !== "0x" && totalSupplyRaw.length >= 66);
  const hasBalanceOf = Boolean(balCheckRaw && balCheckRaw !== "0x" && balCheckRaw.length >= 66);

  if (!hasTotalSupply || !hasBalanceOf || (!hasDecimals && !symbol)) {
    riskFlags.push({
      code: "NOT_AN_ERC20_TOKEN",
      severity: "CRITICAL",
      message: `Contract ${token} does not implement core ERC-20 interface (totalSupply=${hasTotalSupply}, balanceOf=${hasBalanceOf}, decimals=${hasDecimals})`,
      evidence: { hasTotalSupply, hasBalanceOf, hasDecimals, symbol },
    });
    const coverage: CoverageReport = { complete: true, checksExecuted, checksSkipped };
    const { verdict, riskScore } = computeVerdict(riskFlags, coverage);
    return {
      verdict,
      riskScore,
      vm: "EVM",
      chain: params.chain,
      coverage,
      token: { address: token, symbol, name, standard: "NON_ERC20_CONTRACT" },
      market: {},
      roundTripSim: {
        attempted: false,
        executionType: "SKIPPED",
        method: "skipped_non_erc20",
        canBuy: false,
        canSell: false,
        roundTripLossBps: null,
        estimatedBuyTaxBps: null,
        estimatedSellTaxBps: null,
      },
      authorityAndCode: { isContract: true },
      riskFlags,
      simulatedAt: new Date().toISOString(),
      latencyMs: Math.round(performance.now() - startedAt),
    };
  }

  const decimals = hasDecimals ? Number(BigInt(decimalsRaw!.slice(0, 66))) : undefined;
  const proxyInfo = await resolveEvmProxy(params.chain, token, code);
  const inspectedCode =
    proxyInfo.isProxy && proxyInfo.implementation
      ? await ethGetCode(params.chain, proxyInfo.implementation).catch(() => code)
      : code;
  const codeAnalysis = analyzeEvmBytecode(inspectedCode);
  const isRenounced = owner !== null ? owner.toLowerCase() === ZERO_ADDRESS : null;
  const canonical = CANONICAL_ASSETS[params.chain].get(token.toLowerCase());
  const isCanonical = Boolean(canonical);

  if (proxyInfo.isProxy) {
    riskFlags.push({
      code: "UPGRADEABLE_PROXY",
      severity: isCanonical ? "INFO" : "LOW",
      message: `Token uses ${proxyInfo.proxyType} proxy pointing to ${proxyInfo.implementation}; logic can change if admin is active`,
      evidence: proxyInfo,
    });
  }

  if (codeAnalysis.hasSelfdestructOpcode) {
    riskFlags.push({
      code: "CONTRACT_HAS_SELFDESTRUCT",
      severity: "HIGH",
      message: "Token bytecode contains SELFDESTRUCT opcode",
    });
  }

  const hasBlacklist = codeAnalysis.dangerousSelectors.some((s) => /blacklist/i.test(s));
  const hasSetFee = codeAnalysis.dangerousSelectors.some((s) => /fee|tax/i.test(s));
  const hasMint = codeAnalysis.dangerousSelectors.some((s) => /^mint/i.test(s));
  const hasPause = codeAnalysis.dangerousSelectors.some((s) => /^pause/i.test(s));

  if (isCanonical) {
    riskFlags.push({
      code: "CANONICAL_MANAGED_ASSET",
      severity: "INFO",
      message: `Verified canonical asset (${canonical!.symbol} / ${canonical!.name}); standard issuer controls are informational`,
    });
  } else if (isRenounced === false) {
    if (hasBlacklist) {
      riskFlags.push({
        code: "ACTIVE_OWNER_WITH_BLACKLIST",
        severity: "MEDIUM",
        message: `Non-renounced owner (${owner}) with blacklist selector in bytecode`,
      });
    }
    if (hasSetFee) {
      riskFlags.push({
        code: "ACTIVE_OWNER_WITH_MUTABLE_TAX",
        severity: "MEDIUM",
        message: `Non-renounced owner (${owner}) with fee/tax setter selector in bytecode (time-bomb risk)`,
      });
    }
    if (hasMint) {
      riskFlags.push({
        code: "ACTIVE_OWNER_WITH_MINT",
        severity: "LOW",
        message: `Non-renounced owner (${owner}) with mint selector in bytecode`,
      });
    }
    if (hasPause) {
      riskFlags.push({
        code: "ACTIVE_OWNER_WITH_PAUSE",
        severity: "LOW",
        message: `Non-renounced owner (${owner}) with pause selector in bytecode`,
      });
    }
  }

  // Liquidity check
  const liqUsd = pair?.liquidity?.usd;
  if (liqUsd !== undefined && liqUsd < 2000) {
    riskFlags.push({
      code: "EXTREMELY_LOW_LIQUIDITY",
      severity: "HIGH",
      message: `Top DEX pool liquidity is only $${liqUsd.toFixed(0)}`,
      evidence: { liquidityUsd: liqUsd, dex: pair?.dexId },
    });
  } else if (liqUsd !== undefined && liqUsd < 10000) {
    riskFlags.push({
      code: "LOW_LIQUIDITY",
      severity: "MEDIUM",
      message: `Top DEX pool liquidity is $${liqUsd.toFixed(0)}`,
    });
  }

  // Live Multi-Block Buy -> Approve -> Sell Simulation across supported DEX ladder
  const testBuyWei = parseEther(params.testAmountNative ?? "0.005");
  const isWethItself = token.toLowerCase() === EVM_CHAINS[params.chain].weth.toLowerCase();
  let roundTripSim: TokenSafetyResponse["roundTripSim"] = {
    attempted: false,
    executionType: "SKIPPED",
    method: "none",
    canBuy: null,
    canSell: null,
    roundTripLossBps: null,
    estimatedBuyTaxBps: null,
    estimatedSellTaxBps: null,
  };

  // Which candidate route actually executed (null for WETH itself or when nothing executed)
  let usedStrategy: SwapStrategy | null = null;
  let usedSource: DexScreenerPair | null = null;

  if (isWethItself) {
    roundTripSim = {
      attempted: true,
      executionType: "CANONICAL_NATIVE",
      method: "canonical_weth",
      canBuy: true,
      canSell: true,
      roundTripLossBps: 0,
      estimatedBuyTaxBps: 0,
      estimatedSellTaxBps: 0,
    };
    checksExecuted.push("evm_roundtrip_canonical_weth");
  } else {
    const rankedPairs = await lookupRankedPairs(); // cached from the lookup above
    const candidates = (await buildRankedStrategies(params.chain, token, rankedPairs)).slice(0, MAX_ROUTE_ATTEMPTS);
    for (const { strategy: strat, source } of candidates) {
      try {
        const res = await runMultiBlockRoundTrip(params.chain, token, strat, testBuyWei);
        roundTripSim = res;
        // Stop on first pool that executes buy (whether sell passed, failed as honeypot, or 100% buy tax)
        if (res.canBuy === true || res.roundTripLossBps === 10000) {
          checksExecuted.push("evm_multiblock_roundtrip_sim");
          usedStrategy = strat;
          usedSource = source;
          break;
        }
      } catch (err) {
        roundTripSim = {
          ...roundTripSim,
          attempted: true,
          executionType: "LIVE_VM_EXECUTION",
          method: `eth_simulateV1(${strategyLabel(strat)})`,
          canBuy: false,
          buyError: err instanceof Error ? err.message : String(err),
        };
      }
    }
  }

  // Did the round trip run in the pool people actually trade?
  //  - canonical assets: not relevant
  //  - no indexed pool at all: there is no known main pool to compare against
  //  - otherwise the simulated pool must be an indexed pool holding a meaningful share of the main pool's liquidity
  const mainLiquidityUsd = pair?.liquidity?.usd ?? 0;
  const usedLiquidityUsd = usedSource?.liquidity?.usd ?? 0;
  const mainPoolVerified =
    isCanonical ||
    isWethItself ||
    !pair ||
    (usedSource !== null &&
      (mainLiquidityUsd === 0 ||
        usedLiquidityUsd >= mainLiquidityUsd * MAIN_POOL_MIN_LIQUIDITY_SHARE ||
        usedLiquidityUsd >= REPRESENTATIVE_POOL_MIN_LIQUIDITY_USD));

  if (usedStrategy) {
    roundTripSim.viaFallbackRoute = usedSource === null;
    roundTripSim.simulatedPool = usedSource
      ? { pairAddress: usedSource.pairAddress, dexId: usedSource.dexId, liquidityUsd: usedSource.liquidity?.usd }
      : null;
    roundTripSim.mainPoolVerified = mainPoolVerified;
    if (!mainPoolVerified && pair) {
      riskFlags.push({
        code: "MAIN_POOL_NOT_SIMULATED",
        severity: "INFO",
        message: `The token's main pool is on ${pair.dexId} (~$${Math.round(mainLiquidityUsd)} liquidity), which the simulator could not trade; the round trip ran through ${strategyLabel(usedStrategy)}${usedSource ? ` (~$${Math.round(usedLiquidityUsd)})` : " (a generic fallback route)"} instead. A trap keyed to the main pool would not show up there.`,
        evidence: { mainPool: pair.pairAddress, mainDex: pair.dexId, simulatedPool: usedSource?.pairAddress ?? null },
      });
    }
  }

  // FAIL-CLOSED scoring of simulation outcome (fixes 100% buy tax downgrade & null-pair silent SAFE bugs!)
  let simVerified = false;
  if (roundTripSim.canBuy === false && roundTripSim.roundTripLossBps === 10000) {
    simVerified = true;
    riskFlags.push({
      code: "HUNDRED_PERCENT_BUY_TAX_OR_DRAIN",
      severity: "CRITICAL",
      message: roundTripSim.buyError ?? "Buy succeeded on DEX router but 0 tokens received by buyer (100% buy tax / drain)",
    });
  } else if (roundTripSim.canBuy === true && roundTripSim.canSell === false) {
    simVerified = true;
    riskFlags.push({
      code: "HONEYPOT_CANNOT_SELL",
      severity: "CRITICAL",
      message: `Buy succeeded at block ${roundTripSim.blockBuy}, but Sell reverted at block ${roundTripSim.blockSell}: ${roundTripSim.sellError ?? "reverted"}`,
      evidence: { sellError: roundTripSim.sellError },
    });
  } else if (roundTripSim.canBuy === true && roundTripSim.canSell === true) {
    simVerified = true;
    if (roundTripSim.roundTripLossBps !== null) {
      if (roundTripSim.roundTripLossBps >= 3000) {
        riskFlags.push({
          code: "EXTREME_TRANSFER_TAX_OR_LOSS",
          severity: "CRITICAL",
          message: `Live round-trip lost ${(roundTripSim.roundTripLossBps / 100).toFixed(2)}% of capital (extreme tax or trap)`,
          evidence: { roundTripLossBps: roundTripSim.roundTripLossBps },
        });
      } else if (roundTripSim.roundTripLossBps >= 1000) {
        riskFlags.push({
          code: "HIGH_TRANSFER_TAX_OR_SLIPPAGE",
          severity: "HIGH",
          message: `Live round-trip lost ${(roundTripSim.roundTripLossBps / 100).toFixed(2)}% of capital`,
          evidence: { roundTripLossBps: roundTripSim.roundTripLossBps },
        });
      }
    }
    // A clean buy+sell somewhere other than the main pool does not verify the pool people actually use
    if (!mainPoolVerified) {
      checksSkipped.push({
        check: "evm_main_pool_roundtrip",
        reason: `Main pool on ${pair?.dexId ?? "unknown DEX"} could not be simulated; the round trip ran in a different, much smaller pool`,
      });
    }
  } else {
    // Buy could NOT execute on any supported router (either no pool or unsupported DEX like Uniswap V4)
    checksSkipped.push({
      check: "evm_multiblock_roundtrip_sim",
      reason: roundTripSim.buyError ?? "No supported liquid DEX route executed buy->sell round-trip",
    });
    riskFlags.push({
      code: pair ? "BUY_SIMULATION_UNSUPPORTED_OR_FAILED" : "NO_LIQUID_ROUTE_FOUND",
      severity: "INFO",
      message: pair
        ? `Found pool on ${pair.dexId} but could not execute buy->sell via supported routers (${roundTripSim.buyError ?? "unsupported pool"})`
        : "No liquid DEX pool route found to run live buy->sell round-trip simulation",
    });
  }

  // Primary ground truth on EVM is our live multi-block Buy->Approve->Sell simulation + bytecode/proxy + local OFAC.
  // Supplemental GoPlus token_security failures are surfaced transparently in checksSkipped without turning verified live simulations into UNKNOWN.
  const coverage: CoverageReport = {
    // A passing round trip only counts when it ran in (or near) the main pool; findings of a trap stand regardless
    complete: simVerified && (mainPoolVerified || roundTripSim.canSell !== true),
    checksExecuted,
    checksSkipped,
  };

  const { verdict, riskScore } = computeVerdict(riskFlags, coverage);

  return {
    verdict,
    riskScore,
    vm: "EVM",
    chain: params.chain,
    coverage,
    token: {
      address: token,
      symbol: symbol ?? canonical?.symbol ?? pair?.baseToken.symbol,
      name: name ?? canonical?.name ?? pair?.baseToken.name,
      decimals,
      standard: "ERC-20",
    },
    market: {
      dex: pair?.dexId,
      pairAddress: pair?.pairAddress,
      quoteToken: pair?.quoteToken.symbol,
      quoteTokenAddress: pair?.quoteToken.address,
      liquidityUsd: pair?.liquidity?.usd,
      priceUsd: pair?.priceUsd ? Number(pair.priceUsd) : undefined,
      volume24hUsd: pair?.volume?.h24,
    },
    roundTripSim,
    authorityAndCode: {
      isContract,
      isProxy: proxyInfo.isProxy,
      implementation: proxyInfo.implementation,
      ownerOrAdmin: owner,
      isRenounced,
      dangerousSelectors: codeAnalysis.dangerousSelectors,
    },
    riskFlags,
    simulatedAt: new Date().toISOString(),
    latencyMs: Math.round(performance.now() - startedAt),
  };
}
