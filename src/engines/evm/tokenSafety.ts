import {
  decodeFunctionResult,
  encodeFunctionData,
  parseAbi,
  parseEther,
  type Hex,
} from "viem";
import { APP_CONFIG, CANONICAL_ASSETS, EVM_CHAINS, type EvmChain } from "../../config.ts";
import { computeVerdict, type RiskFlag, type TokenSafetyResponse } from "../../types.ts";
import {
  analyzeEvmBytecode,
  decodeRevertData,
  ethCallRaw,
  ethGetCode,
  ethSimulateV1,
  resolveEvmProxy,
  toHexQty,
} from "./rpc.ts";

const TEST_TRADER = "0x000000000000000000000000000000000000f12e" as `0x${string}`;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

const ERC20_META_ABI = parseAbi([
  "function symbol() view returns (string)",
  "function name() view returns (string)",
  "function decimals() view returns (uint8)",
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

const UNISWAP_V3_ROUTER_ABI = parseAbi([
  "function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96)) payable returns (uint256 amountOut)",
]);

const UNISWAP_V3_POOL_ABI = parseAbi([
  "function fee() view returns (uint24)",
]);

const AERODROME_V2_ROUTER_ABI = parseAbi([
  "function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline) returns (uint256[] amounts)",
]);

interface DexScreenerPair {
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

async function fetchBestDexPair(chain: EvmChain, tokenAddress: string): Promise<DexScreenerPair | null> {
  try {
    const res = await fetch(
      `https://api.dexscreener.com/latest/dex/tokens/${tokenAddress}`,
      { signal: AbortSignal.timeout(Math.min(APP_CONFIG.simTimeoutMs, 4000)) }
    );
    if (!res.ok) return null;
    const json = (await res.json()) as { pairs?: DexScreenerPair[] };
    const tokenLower = tokenAddress.toLowerCase();
    // Strictly require queried token to be the pair's baseToken so priceUsd/symbol belong to this token
    const pairs = (json.pairs ?? []).filter(
      (p) => p.chainId.toLowerCase() === chain && p.baseToken.address.toLowerCase() === tokenLower
    );
    if (pairs.length === 0) return null;

    const cfg = EVM_CHAINS[chain];
    const wethLower = cfg.weth.toLowerCase();
    const usdcLower = cfg.usdc.toLowerCase();

    // Prefer liquid pairs quoted in WETH or USDC on supported routers
    pairs.sort((a, b) => {
      const aQuoteBonus =
        a.quoteToken.address.toLowerCase() === wethLower ? 2 :
        a.quoteToken.address.toLowerCase() === usdcLower ? 1.5 : 1;
      const bQuoteBonus =
        b.quoteToken.address.toLowerCase() === wethLower ? 2 :
        b.quoteToken.address.toLowerCase() === usdcLower ? 1.5 : 1;
      return (b.liquidity?.usd ?? 0) * bQuoteBonus - (a.liquidity?.usd ?? 0) * aQuoteBonus;
    });

    return pairs[0] ?? null;
  } catch {
    return null;
  }
}

async function readErc20String(chain: EvmChain, token: string, fn: "symbol" | "name"): Promise<string | undefined> {
  const raw = await ethCallRaw(chain, token, encodeFunctionData({ abi: ERC20_META_ABI, functionName: fn }));
  if (!raw || raw === "0x") return undefined;
  try {
    return decodeFunctionResult({ abi: ERC20_META_ABI, functionName: fn, data: raw }) as string;
  } catch {
    // Handle non-standard bytes32 string tokens (e.g., MKR)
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
  | { kind: "UNISWAP_V3"; router: `0x${string}`; fee: number; pathQuote: `0x${string}` }
  | { kind: "UNISWAP_V2"; router: `0x${string}`; path: `0x${string}`[] }
  | { kind: "AERODROME_V2"; router: `0x${string}`; factory: `0x${string}`; stable: boolean };

async function buildSwapStrategy(
  chain: EvmChain,
  tokenAddress: `0x${string}`,
  pair: DexScreenerPair | null
): Promise<SwapStrategy | null> {
  const cfg = EVM_CHAINS[chain];
  const weth = cfg.weth;
  const usdc = cfg.usdc;

  if (pair) {
    const dex = pair.dexId.toLowerCase();
    const labels = (pair.labels ?? []).map((l) => l.toLowerCase());
    const quoteLower = pair.quoteToken.address.toLowerCase();
    const isDirectWeth = quoteLower === weth.toLowerCase();
    const isUsdc = quoteLower === usdc.toLowerCase();

    // Uniswap V3
    if (dex.includes("uniswap") && (labels.includes("v3") || labels.includes("v3-like")) && cfg.routers.uniswapV3 && isDirectWeth) {
      const feeRaw = await ethCallRaw(
        chain,
        pair.pairAddress,
        encodeFunctionData({ abi: UNISWAP_V3_POOL_ABI, functionName: "fee" })
      );
      const fee = feeRaw && feeRaw !== "0x" ? Number(BigInt(feeRaw)) : 3000;
      return { kind: "UNISWAP_V3", router: cfg.routers.uniswapV3, fee, pathQuote: weth };
    }

    // Aerodrome V2 on Base
    if (dex.includes("aerodrome") && !labels.includes("slipstream") && !labels.includes("cl") && cfg.routers.aerodromeV2 && cfg.routers.aerodromeV2Factory && isDirectWeth) {
      return {
        kind: "AERODROME_V2",
        router: cfg.routers.aerodromeV2,
        factory: cfg.routers.aerodromeV2Factory,
        stable: labels.includes("stable"),
      };
    }

    // Uniswap V2 (direct WETH or 2-hop WETH -> USDC -> Token)
    if (dex.includes("uniswap") && labels.includes("v2") && cfg.routers.uniswapV2) {
      if (isDirectWeth) return { kind: "UNISWAP_V2", router: cfg.routers.uniswapV2, path: [weth, tokenAddress] };
      if (isUsdc) return { kind: "UNISWAP_V2", router: cfg.routers.uniswapV2, path: [weth, usdc, tokenAddress] };
    }
  }

  // Fallback ladder when DexScreener doesn't expose exact v2/v3 label: try V3 (3000/500/10000) then V2
  if (cfg.routers.uniswapV3) {
    return { kind: "UNISWAP_V3", router: cfg.routers.uniswapV3, fee: 3000, pathQuote: weth };
  }
  if (cfg.routers.uniswapV2) {
    return { kind: "UNISWAP_V2", router: cfg.routers.uniswapV2, path: [weth, tokenAddress] };
  }
  return null;
}

function encodeSwapBuy(
  strategy: SwapStrategy,
  weth: `0x${string}`,
  token: `0x${string}`,
  amountIn: bigint,
  deadline: bigint
): { to: `0x${string}`; data: Hex } {
  if (strategy.kind === "UNISWAP_V3") {
    return {
      to: strategy.router,
      data: encodeFunctionData({
        abi: UNISWAP_V3_ROUTER_ABI,
        functionName: "exactInputSingle",
        args: [
          {
            tokenIn: weth,
            tokenOut: token,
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
  if (strategy.kind === "AERODROME_V2") {
    return {
      to: strategy.router,
      data: encodeFunctionData({
        abi: AERODROME_V2_ROUTER_ABI,
        functionName: "swapExactTokensForTokens",
        args: [
          amountIn,
          0n,
          [{ from: weth, to: token, stable: strategy.stable, factory: strategy.factory }],
          TEST_TRADER,
          deadline,
        ],
      }),
    };
  }
  return {
    to: strategy.router,
    data: encodeFunctionData({
      abi: UNISWAP_V2_ROUTER_ABI,
      functionName: "swapExactTokensForTokensSupportingFeeOnTransferTokens",
      args: [amountIn, 0n, strategy.path, TEST_TRADER, deadline],
    }),
  };
}

function encodeSwapSell(
  strategy: SwapStrategy,
  weth: `0x${string}`,
  token: `0x${string}`,
  amountIn: bigint,
  deadline: bigint
): { to: `0x${string}`; data: Hex } {
  if (strategy.kind === "UNISWAP_V3") {
    return {
      to: strategy.router,
      data: encodeFunctionData({
        abi: UNISWAP_V3_ROUTER_ABI,
        functionName: "exactInputSingle",
        args: [
          {
            tokenIn: token,
            tokenOut: weth,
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
  if (strategy.kind === "AERODROME_V2") {
    return {
      to: strategy.router,
      data: encodeFunctionData({
        abi: AERODROME_V2_ROUTER_ABI,
        functionName: "swapExactTokensForTokens",
        args: [
          amountIn,
          0n,
          [{ from: token, to: weth, stable: strategy.stable, factory: strategy.factory }],
          TEST_TRADER,
          deadline,
        ],
      }),
    };
  }
  return {
    to: strategy.router,
    data: encodeFunctionData({
      abi: UNISWAP_V2_ROUTER_ABI,
      functionName: "swapExactTokensForTokensSupportingFeeOnTransferTokens",
      args: [amountIn, 0n, [...strategy.path].reverse(), TEST_TRADER, deadline],
    }),
  };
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

  const depositData = encodeFunctionData({ abi: WETH_ABI, functionName: "deposit" });
  const approveWethData = encodeFunctionData({
    abi: WETH_ABI,
    functionName: "approve",
    args: [strategy.router, testBuyWei],
  });
  const buyCall = encodeSwapBuy(strategy, cfg.weth, token, testBuyWei, deadline);
  const tokenBalData = encodeFunctionData({
    abi: ERC20_META_ABI,
    functionName: "balanceOf",
    args: [TEST_TRADER],
  });

  // Step 1: Simulate Block N buy to measure exact tokensReceived
  const step1 = await ethSimulateV1(chain, {
    blockStateCalls: [
      {
        stateOverrides: {
          [TEST_TRADER]: { balance: traderEthOverride },
        },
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
  });

  const b0 = step1.blocks[0];
  const buyRes = b0?.calls?.[2];
  const balRes = b0?.calls?.[3];
  const blockBuy = b0?.number ? Number(BigInt(b0.number)) : undefined;

  if (!buyRes || buyRes.status !== "0x1") {
    return {
      attempted: true,
      method: `eth_simulateV1(${strategy.kind})`,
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
      method: `eth_simulateV1(${strategy.kind})`,
      canBuy: false,
      canSell: false,
      roundTripLossBps: 10000,
      estimatedBuyTaxBps: 10000,
      estimatedSellTaxBps: null,
      buyError: "Buy succeeded but 0 tokens received by buyer (100% buy tax / drain)",
      blockBuy,
    };
  }

  // Step 2: Simulate 2-block sequence [Block N: Buy] -> [Block N+1 (+12s): Approve + Sell]
  // Using Block N+1 defeats false positives on legitimate anti-MEV same-block transfer cooldowns.
  const approveTokenData = encodeFunctionData({
    abi: ERC20_META_ABI,
    functionName: "approve",
    args: [strategy.router, tokensReceived],
  });
  const sellCall = encodeSwapSell(strategy, cfg.weth, token, tokensReceived, deadline);
  const wethBalData = encodeFunctionData({
    abi: WETH_ABI,
    functionName: "balanceOf",
    args: [TEST_TRADER],
  });

  const step2 = await ethSimulateV1(chain, {
    blockStateCalls: [
      {
        stateOverrides: {
          [TEST_TRADER]: { balance: traderEthOverride },
        },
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
  });

  const b1 = step2.blocks[1];
  const approveRes = b1?.calls?.[0];
  const sellRes = b1?.calls?.[1];
  const wethRes = b1?.calls?.[2];
  const blockSell = b1?.number ? Number(BigInt(b1.number)) : undefined;

  if (!approveRes || approveRes.status !== "0x1") {
    return {
      attempted: true,
      method: `eth_simulateV1(${strategy.kind}, N->N+1)`,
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
      method: `eth_simulateV1(${strategy.kind}, N->N+1)`,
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
    wethReturned >= testBuyWei
      ? 0
      : Number(((testBuyWei - wethReturned) * 10000n) / testBuyWei);

  // Subtract standard round-trip pool fee (~60 bps on 0.30% pools) to isolate excess transfer tax
  const expectedDexFeeBps = strategy.kind === "UNISWAP_V3" ? Math.round((strategy.fee / 100) * 2) : 60;
  const excessTaxBps = Math.max(0, lossBps - expectedDexFeeBps);

  return {
    attempted: true,
    method: `eth_simulateV1(${strategy.kind}, N->N+1)`,
    canBuy: true,
    canSell: wethReturned > 0n,
    roundTripLossBps: lossBps,
    estimatedBuyTaxBps: null,
    estimatedSellTaxBps: excessTaxBps,
    blockBuy,
    blockSell,
  };
}

export async function runEvmTokenSafety(params: {
  chain: EvmChain;
  tokenAddress: string;
  testAmountNative?: string;
}): Promise<TokenSafetyResponse> {
  const startedAt = performance.now();
  const token = params.tokenAddress as `0x${string}`;
  const riskFlags: RiskFlag[] = [];

  const [code, symbol, name, decimalsRaw, owner, pair] = await Promise.all([
    ethGetCode(params.chain, token),
    readErc20String(params.chain, token, "symbol"),
    readErc20String(params.chain, token, "name"),
    ethCallRaw(params.chain, token, encodeFunctionData({ abi: ERC20_META_ABI, functionName: "decimals" })),
    readErc20Owner(params.chain, token),
    fetchBestDexPair(params.chain, token),
  ]);

  const decimals = decimalsRaw && decimalsRaw !== "0x" ? Number(BigInt(decimalsRaw.slice(0, 66))) : undefined;
  const isContract = code !== "0x" && code.length > 2;

  if (!isContract) {
    riskFlags.push({
      code: "TOKEN_NOT_A_CONTRACT",
      severity: "CRITICAL",
      message: `No bytecode deployed at ${token} on ${params.chain}`,
    });
    const { verdict, riskScore } = computeVerdict(riskFlags);
    return {
      verdict,
      riskScore,
      vm: "EVM",
      chain: params.chain,
      token: { address: token, standard: "NONE" },
      market: {},
      roundTripSim: {
        attempted: false,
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

  // Proxy + Bytecode analysis (analyze implementation bytecode when proxied)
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

  // Market liquidity check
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

  // Live Multi-Block Buy -> Approve -> Sell Simulation
  const testBuyWei = parseEther(params.testAmountNative ?? "0.005");
  const isWethItself = token.toLowerCase() === EVM_CHAINS[params.chain].weth.toLowerCase();
  let roundTripSim: TokenSafetyResponse["roundTripSim"] = {
    attempted: false,
    method: "none",
    canBuy: null,
    canSell: null,
    roundTripLossBps: null,
    estimatedBuyTaxBps: null,
    estimatedSellTaxBps: null,
  };

  if (isWethItself) {
    roundTripSim = {
      attempted: true,
      method: "canonical_weth",
      canBuy: true,
      canSell: true,
      roundTripLossBps: 0,
      estimatedBuyTaxBps: 0,
      estimatedSellTaxBps: 0,
    };
  } else {
    const strategy = await buildSwapStrategy(params.chain, token, pair);
    if (strategy) {
      try {
        roundTripSim = await runMultiBlockRoundTrip(params.chain, token, strategy, testBuyWei);
        // If fallback V3 3000bps failed on buy, try 500bps & 10000bps or V2 once
        if (roundTripSim.canBuy === false && strategy.kind === "UNISWAP_V3") {
          const fallbackFees = [500, 10000, 100].filter((f) => f !== strategy.fee);
          for (const altFee of fallbackFees) {
            const alt = await runMultiBlockRoundTrip(
              params.chain,
              token,
              { ...strategy, fee: altFee },
              testBuyWei
            );
            if (alt.canBuy) {
              roundTripSim = alt;
              break;
            }
          }
          if (roundTripSim.canBuy === false && EVM_CHAINS[params.chain].routers.uniswapV2) {
            const altV2 = await runMultiBlockRoundTrip(
              params.chain,
              token,
              {
                kind: "UNISWAP_V2",
                router: EVM_CHAINS[params.chain].routers.uniswapV2!,
                path: [EVM_CHAINS[params.chain].weth, token],
              },
              testBuyWei
            );
            if (altV2.canBuy) roundTripSim = altV2;
          }
        }
      } catch (err) {
        roundTripSim.buyError = err instanceof Error ? err.message : String(err);
      }
    }
  }

  // Score simulation findings
  if (roundTripSim.attempted) {
    if (roundTripSim.canBuy === true && roundTripSim.canSell === false) {
      riskFlags.push({
        code: "HONEYPOT_CANNOT_SELL",
        severity: "CRITICAL",
        message: `Buy succeeded at block ${roundTripSim.blockBuy}, but Sell reverted at block ${roundTripSim.blockSell}: ${roundTripSim.sellError ?? "reverted"}`,
        evidence: { sellError: roundTripSim.sellError },
      });
    } else if (roundTripSim.canBuy === false && pair && (pair.liquidity?.usd ?? 0) > 2000) {
      riskFlags.push({
        code: "BUY_SIMULATION_FAILED",
        severity: "MEDIUM",
        message: `Could not simulate buy on supported router (${roundTripSim.method}): ${roundTripSim.buyError ?? "no direct WETH pool route"}`,
      });
    } else if (roundTripSim.roundTripLossBps !== null) {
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
  } else {
    riskFlags.push({
      code: "NO_LIQUID_ROUTE_FOUND",
      severity: "MEDIUM",
      message: "No liquid DEX pool route found to run buy/sell round-trip simulation",
    });
  }

  const { verdict, riskScore } = computeVerdict(riskFlags);

  return {
    verdict,
    riskScore,
    vm: "EVM",
    chain: params.chain,
    token: {
      address: token,
      symbol: symbol ?? pair?.baseToken.symbol,
      name: name ?? pair?.baseToken.name,
      decimals,
      standard: "ERC-20",
    },
    market: {
      dex: pair?.dexId,
      pairAddress: pair?.pairAddress,
      quoteToken: pair?.quoteToken.symbol,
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
