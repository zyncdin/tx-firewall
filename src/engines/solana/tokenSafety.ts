import { APP_CONFIG, CANONICAL_ASSETS } from "../../config.ts";
import { computeVerdict, type RiskFlag, type TokenSafetyResponse } from "../../types.ts";
import { solanaRpcCall } from "./preflight.ts";

const WSOL_MINT = "So11111111111111111111111111111111111111112";
const TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

interface SolanaMintAccount {
  value: {
    owner: string;
    data: {
      program: string;
      parsed: {
        type: string;
        info: {
          decimals: number;
          isInitialized: boolean;
          mintAuthority: string | null;
          freezeAuthority: string | null;
          supply: string;
          extensions?: Array<{ extension: string; state?: Record<string, unknown> }>;
        };
      };
    };
  } | null;
}

interface JupiterQuote {
  inAmount: string;
  outAmount: string;
  priceImpactPct?: string;
  routePlan?: Array<{ swapInfo?: { label?: string } }>;
  error?: string;
}

interface DexScreenerPair {
  chainId: string;
  dexId: string;
  pairAddress: string;
  baseToken: { address: string; symbol?: string; name?: string };
  quoteToken: { address: string; symbol?: string };
  priceUsd?: string;
  liquidity?: { usd?: number };
  volume?: { h24?: number };
}

async function fetchJupiterQuote(
  inputMint: string,
  outputMint: string,
  amountLamports: string
): Promise<JupiterQuote | null> {
  try {
    const url = `${APP_CONFIG.jupiterApiUrl}/quote?inputMint=${encodeURIComponent(inputMint)}&outputMint=${encodeURIComponent(outputMint)}&amount=${encodeURIComponent(amountLamports)}&slippageBps=500`;
    const res = await fetch(url, { signal: AbortSignal.timeout(Math.min(APP_CONFIG.simTimeoutMs, 4000)) });
    if (!res.ok) return null;
    const json = (await res.json()) as JupiterQuote;
    if (json.error || !json.outAmount) return null;
    return json;
  } catch {
    return null;
  }
}

async function fetchSolanaDexPair(mint: string): Promise<DexScreenerPair | null> {
  try {
    const res = await fetch(`https://api.dexscreener.com/latest/dex/tokens/${mint}`, {
      signal: AbortSignal.timeout(Math.min(APP_CONFIG.simTimeoutMs, 4000)),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as { pairs?: DexScreenerPair[] };
    const pairs = (json.pairs ?? []).filter(
      (p) => p.chainId.toLowerCase() === "solana" && p.baseToken.address === mint
    );
    pairs.sort((a, b) => (b.liquidity?.usd ?? 0) - (a.liquidity?.usd ?? 0));
    return pairs[0] ?? null;
  } catch {
    return null;
  }
}

export async function runSolanaTokenSafety(params: {
  tokenAddress: string;
  testAmountNative?: string;
}): Promise<TokenSafetyResponse> {
  const startedAt = performance.now();
  const mint = params.tokenAddress;
  const riskFlags: RiskFlag[] = [];

  const testSol = Number(params.testAmountNative ?? "0.05");
  const testLamports = BigInt(Math.max(1_000_000, Math.round(testSol * 1e9)));

  const [acctRes, pair, buyQuote] = await Promise.all([
    solanaRpcCall<SolanaMintAccount>("getAccountInfo", [mint, { encoding: "jsonParsed", commitment: "confirmed" }]),
    fetchSolanaDexPair(mint),
    mint === WSOL_MINT
      ? Promise.resolve(null)
      : fetchJupiterQuote(WSOL_MINT, mint, testLamports.toString()),
  ]);

  const acct = acctRes.result.value;
  if (!acct || acct.data?.parsed?.type !== "mint") {
    riskFlags.push({
      code: "INVALID_SPL_MINT",
      severity: "CRITICAL",
      message: `Account ${mint} is not a valid initialized SPL or Token-2022 mint`,
    });
    const { verdict, riskScore } = computeVerdict(riskFlags);
    return {
      verdict,
      riskScore,
      vm: "SVM",
      chain: "solana",
      token: { address: mint, standard: "NONE" },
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

  const info = acct.data.parsed.info;
  const isToken2022 = acct.owner === TOKEN_2022_PROGRAM;
  const extensions = info.extensions ?? [];
  const extNames = extensions.map((e) => e.extension);

  const canonical = CANONICAL_ASSETS.solana.get(mint);
  const isCanonical = Boolean(canonical);

  // 1. Mint & Freeze Authority Checks
  if (isCanonical) {
    riskFlags.push({
      code: "CANONICAL_MANAGED_ASSET",
      severity: "INFO",
      message: `Verified canonical Solana asset (${canonical!.symbol} / ${canonical!.name}); standard issuer mint/freeze authorities are informational`,
      evidence: { mintAuthority: info.mintAuthority, freezeAuthority: info.freezeAuthority },
    });
  } else {
    if (info.freezeAuthority) {
      riskFlags.push({
        code: "SOLANA_FREEZE_AUTHORITY_ACTIVE",
        severity: "HIGH",
        message: `Mint has active freezeAuthority (${info.freezeAuthority}) — can freeze buyer token accounts post-purchase (honeypot vector)`,
        evidence: { freezeAuthority: info.freezeAuthority },
      });
    }
    if (info.mintAuthority) {
      riskFlags.push({
        code: "SOLANA_MINT_AUTHORITY_ACTIVE",
        severity: "MEDIUM",
        message: `Mint has active mintAuthority (${info.mintAuthority}) — unlimited supply dilution possible`,
        evidence: { mintAuthority: info.mintAuthority },
      });
    }
  }

  // 2. Token-2022 Dangerous Extension Checks
  let transferFeeBps: number | null = null;
  for (const ext of extensions) {
    if (ext.extension === "permanentDelegate") {
      riskFlags.push({
        code: "TOKEN2022_PERMANENT_DELEGATE",
        severity: "CRITICAL",
        message: "Token-2022 permanentDelegate extension enabled — issuer can burn or transfer tokens directly out of ANY holder wallet",
        evidence: ext.state,
      });
    } else if (ext.extension === "nonTransferable") {
      riskFlags.push({
        code: "TOKEN2022_NON_TRANSFERABLE",
        severity: "CRITICAL",
        message: "Token-2022 nonTransferable (soulbound) extension enabled — cannot be sold or transferred",
      });
    } else if (ext.extension === "transferHook") {
      const progId = (ext.state as { programId?: string } | undefined)?.programId;
      if (progId && progId !== "11111111111111111111111111111111") {
        riskFlags.push({
          code: "TOKEN2022_TRANSFER_HOOK",
          severity: "HIGH",
          message: `Token-2022 executes custom transferHook program (${progId}) on every transfer — dynamic honeypot vector`,
          evidence: ext.state,
        });
      }
    } else if (ext.extension === "transferFeeConfig") {
      const newer = (ext.state as { newerTransferFee?: { transferFeeBasisPoints?: number } } | undefined)
        ?.newerTransferFee?.transferFeeBasisPoints;
      if (typeof newer === "number" && newer > 0) {
        transferFeeBps = newer;
        if (newer >= 1500) {
          riskFlags.push({
            code: "TOKEN2022_EXTREME_TRANSFER_FEE",
            severity: "CRITICAL",
            message: `Token-2022 protocol transfer fee is ${(newer / 100).toFixed(2)}%`,
            evidence: { transferFeeBps: newer },
          });
        } else if (newer >= 300) {
          riskFlags.push({
            code: "TOKEN2022_TRANSFER_FEE",
            severity: "MEDIUM",
            message: `Token-2022 protocol transfer fee is ${(newer / 100).toFixed(2)}%`,
            evidence: { transferFeeBps: newer },
          });
        }
      }
    }
  }

  // 3. Liquidity Check
  const liqUsd = pair?.liquidity?.usd;
  if (liqUsd !== undefined && liqUsd < 2000) {
    riskFlags.push({
      code: "EXTREMELY_LOW_LIQUIDITY",
      severity: "HIGH",
      message: `Top Solana pool liquidity is only $${liqUsd.toFixed(0)}`,
    });
  } else if (liqUsd !== undefined && liqUsd < 10000) {
    riskFlags.push({
      code: "LOW_LIQUIDITY",
      severity: "MEDIUM",
      message: `Top Solana pool liquidity is $${liqUsd.toFixed(0)}`,
    });
  }

  // 4. Jupiter Forward + Reverse Round-Trip Quote Check
  let roundTripSim: TokenSafetyResponse["roundTripSim"] = {
    attempted: false,
    method: "jupiter_roundtrip",
    canBuy: null,
    canSell: null,
    roundTripLossBps: null,
    estimatedBuyTaxBps: transferFeeBps,
    estimatedSellTaxBps: transferFeeBps,
  };

  if (mint === WSOL_MINT) {
    roundTripSim = {
      attempted: true,
      method: "canonical_wsol",
      canBuy: true,
      canSell: true,
      roundTripLossBps: 0,
      estimatedBuyTaxBps: 0,
      estimatedSellTaxBps: 0,
    };
  } else if (buyQuote && BigInt(buyQuote.outAmount) > 0n) {
    const sellQuote = await fetchJupiterQuote(mint, WSOL_MINT, buyQuote.outAmount);
    if (sellQuote && BigInt(sellQuote.outAmount) > 0n) {
      const returnedLamports = BigInt(sellQuote.outAmount);
      const lossBps =
        returnedLamports >= testLamports
          ? 0
          : Number(((testLamports - returnedLamports) * 10000n) / testLamports);
      roundTripSim = {
        attempted: true,
        method: "jupiter_v1_roundtrip",
        canBuy: true,
        canSell: true,
        roundTripLossBps: lossBps,
        estimatedBuyTaxBps: transferFeeBps,
        estimatedSellTaxBps: transferFeeBps,
      };
      if (lossBps >= 3000) {
        riskFlags.push({
          code: "EXTREME_ROUNDTRIP_LOSS",
          severity: "CRITICAL",
          message: `Jupiter SOL->Token->SOL round-trip loses ${(lossBps / 100).toFixed(2)}% of capital`,
          evidence: { roundTripLossBps: lossBps },
        });
      } else if (lossBps >= 1000) {
        riskFlags.push({
          code: "HIGH_ROUNDTRIP_LOSS",
          severity: "HIGH",
          message: `Jupiter SOL->Token->SOL round-trip loses ${(lossBps / 100).toFixed(2)}% of capital`,
          evidence: { roundTripLossBps: lossBps },
        });
      }
    } else {
      roundTripSim = {
        attempted: true,
        method: "jupiter_v1_roundtrip",
        canBuy: true,
        canSell: false,
        roundTripLossBps: 10000,
        estimatedBuyTaxBps: transferFeeBps,
        estimatedSellTaxBps: 10000,
        sellError: "Forward SOL->Token route exists, but reverse Token->SOL route failed on Jupiter",
      };
      riskFlags.push({
        code: "HONEYPOT_NO_SELL_ROUTE",
        severity: "CRITICAL",
        message: "Token can be bought on Jupiter, but has no executable sell route back to SOL",
      });
    }
  } else {
    riskFlags.push({
      code: "NO_LIQUID_ROUTE_FOUND",
      severity: "MEDIUM",
      message: "No executable Jupiter swap route found for this Solana mint",
    });
  }

  const { verdict, riskScore } = computeVerdict(riskFlags);

  return {
    verdict,
    riskScore,
    vm: "SVM",
    chain: "solana",
    token: {
      address: mint,
      symbol: canonical?.symbol ?? pair?.baseToken.symbol,
      name: canonical?.name ?? pair?.baseToken.name,
      decimals: info.decimals,
      standard: isToken2022 ? "TOKEN-2022" : "SPL",
    },
    market: {
      dex: pair?.dexId,
      pairAddress: pair?.pairAddress,
      quoteToken: pair?.quoteToken.symbol,
      liquidityUsd: liqUsd,
      priceUsd: pair?.priceUsd ? Number(pair.priceUsd) : undefined,
      volume24hUsd: pair?.volume?.h24,
    },
    roundTripSim,
    authorityAndCode: {
      isContract: true,
      isRenounced: info.mintAuthority === null && info.freezeAuthority === null,
      solanaMintAuthority: info.mintAuthority,
      solanaFreezeAuthority: info.freezeAuthority,
      solanaToken2022Extensions: extNames,
    },
    riskFlags,
    simulatedAt: new Date().toISOString(),
    latencyMs: Math.round(performance.now() - startedAt),
  };
}
