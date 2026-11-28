import { APP_CONFIG, CANONICAL_ASSETS } from "../../config.ts";
import { checkSolanaTokenIntel } from "../../services/threatIntel.ts";
import {
  computeVerdict,
  type CoverageReport,
  type RiskFlag,
  type TokenSafetyResponse,
} from "../../types.ts";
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
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const url = `${APP_CONFIG.jupiterApiUrl}/quote?inputMint=${encodeURIComponent(inputMint)}&outputMint=${encodeURIComponent(outputMint)}&amount=${encodeURIComponent(amountLamports)}&slippageBps=500`;
      const res = await fetch(url, { signal: AbortSignal.timeout(Math.min(APP_CONFIG.simTimeoutMs, 4000)) });
      if (!res.ok) continue;
      const json = (await res.json()) as JupiterQuote;
      if (json.error || !json.outAmount) return null;
      return json;
    } catch {
      // retry once on transient network drop
    }
  }
  return null;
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
  const checksExecuted: string[] = [];
  const checksSkipped: CoverageReport["checksSkipped"] = [];

  const testSol = Number(params.testAmountNative ?? "0.05");
  const testLamports = BigInt(Math.max(1_000_000, Math.round(testSol * 1e9)));

  const [acctRes, pair, buyQuote, mintThreat] = await Promise.all([
    solanaRpcCall<SolanaMintAccount>("getAccountInfo", [mint, { encoding: "jsonParsed", commitment: "confirmed" }]),
    fetchSolanaDexPair(mint),
    mint === WSOL_MINT ? Promise.resolve(null) : fetchJupiterQuote(WSOL_MINT, mint, testLamports.toString()),
    checkSolanaTokenIntel(mint),
  ]);

  checksExecuted.push("solana_mint_account_inspect", "ofac_local_threat_registry");
  if (mintThreat.liveChecked) checksExecuted.push("goplus_solana_token_security");
  else checksSkipped.push({ check: "goplus_solana_token_security", reason: mintThreat.liveError ?? "unavailable" });
  riskFlags.push(...mintThreat.flags);

  const acct = acctRes.result.value;
  if (!acct || acct.data?.parsed?.type !== "mint") {
    riskFlags.push({
      code: "INVALID_SPL_MINT",
      severity: "CRITICAL",
      message: `Account ${mint} is not a valid initialized SPL or Token-2022 mint`,
    });
    const coverage: CoverageReport = { complete: true, checksExecuted, checksSkipped };
    const { verdict, riskScore } = computeVerdict(riskFlags, coverage);
    return {
      verdict,
      riskScore,
      vm: "SVM",
      chain: "solana",
      coverage,
      token: { address: mint, standard: "NONE" },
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
      message: `Verified canonical Solana asset (${canonical!.symbol} / ${canonical!.name}); standard issuer authorities/extensions are informational`,
      evidence: {
        mintAuthority: info.mintAuthority,
        freezeAuthority: info.freezeAuthority,
        extensions: extNames,
      },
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

  // 2. Token-2022 Dangerous Extension Checks (skipped as severity penalty ONLY for regulated canonical assets like Paxos PYUSD)
  let transferFeeBps: number | null = null;
  let hasActiveTransferHook = false;
  for (const ext of extensions) {
    if (ext.extension === "permanentDelegate") {
      if (!isCanonical) {
        riskFlags.push({
          code: "TOKEN2022_PERMANENT_DELEGATE",
          severity: "CRITICAL",
          message: "Token-2022 permanentDelegate extension enabled — issuer can burn or transfer tokens directly out of ANY holder wallet",
          evidence: ext.state,
        });
      }
    } else if (ext.extension === "defaultAccountState") {
      // New holder accounts are created frozen: a buyer receives tokens they cannot move until the issuer thaws them
      const accountState = (ext.state as { accountState?: string } | undefined)?.accountState;
      if (accountState === "frozen" && !isCanonical) {
        riskFlags.push({
          code: "TOKEN2022_DEFAULT_ACCOUNT_FROZEN",
          severity: "CRITICAL",
          message: "Token-2022 defaultAccountState is 'frozen' — every new holder account starts frozen, so buyers cannot transfer or sell unless the issuer thaws them",
          evidence: ext.state,
        });
      }
    } else if (ext.extension === "pausableConfig" || ext.extension === "pausable") {
      const st = ext.state as { paused?: boolean; authority?: string | null } | undefined;
      if (st?.paused === true) {
        riskFlags.push({
          code: "TOKEN2022_TRANSFERS_PAUSED",
          severity: "CRITICAL",
          message: "Token-2022 pausable extension: transfers are currently paused by the issuer",
          evidence: ext.state,
        });
      } else if (st?.authority && !isCanonical) {
        riskFlags.push({
          code: "TOKEN2022_PAUSABLE",
          severity: "MEDIUM",
          message: `Token-2022 pausable extension: ${st.authority} can pause all transfers at any time`,
          evidence: ext.state,
        });
      }
    } else if (ext.extension === "nonTransferable") {
      riskFlags.push({
        code: "TOKEN2022_NON_TRANSFERABLE",
        severity: "CRITICAL",
        message: "Token-2022 nonTransferable (soulbound) extension enabled — cannot be sold or transferred",
      });
    } else if (ext.extension === "transferHook") {
      const progId = (ext.state as { programId?: string } | undefined)?.programId;
      if (progId && progId !== "11111111111111111111111111111111") {
        hasActiveTransferHook = true;
        riskFlags.push({
          code: "TOKEN2022_TRANSFER_HOOK",
          severity: "HIGH",
          message: `Token-2022 executes custom transferHook program (${progId}) on every transfer — Jupiter quotes do NOT execute custom hook bytecode`,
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

  // 4. Jupiter Forward + Reverse Quote Check (explicitly labeled QUOTE_ONLY — not SVM bytecode execution)
  let roundTripSim: TokenSafetyResponse["roundTripSim"] = {
    attempted: false,
    executionType: "SKIPPED",
    method: "jupiter_v1_quote_only",
    canBuy: null,
    canSell: null,
    roundTripLossBps: null,
    estimatedBuyTaxBps: transferFeeBps,
    estimatedSellTaxBps: transferFeeBps,
  };
  let quoteVerified = false;

  if (mint === WSOL_MINT) {
    quoteVerified = true;
    roundTripSim = {
      attempted: true,
      executionType: "CANONICAL_NATIVE",
      method: "canonical_wsol",
      canBuy: true,
      canSell: true,
      roundTripLossBps: 0,
      estimatedBuyTaxBps: 0,
      estimatedSellTaxBps: 0,
    };
    checksExecuted.push("solana_canonical_wsol");
  } else if (buyQuote && BigInt(buyQuote.outAmount) > 0n) {
    checksExecuted.push("solana_jupiter_roundtrip_quote");
    const sellQuote = await fetchJupiterQuote(mint, WSOL_MINT, buyQuote.outAmount);
    if (sellQuote && BigInt(sellQuote.outAmount) > 0n) {
      quoteVerified = true;
      const returnedLamports = BigInt(sellQuote.outAmount);
      const lossBps =
        returnedLamports >= testLamports
          ? 0
          : Number(((testLamports - returnedLamports) * 10000n) / testLamports);
      roundTripSim = {
        attempted: true,
        executionType: "QUOTE_ONLY",
        method: "jupiter_v1_quote_only",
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
          message: `Jupiter SOL->Token->SOL quote round-trip loses ${(lossBps / 100).toFixed(2)}% of capital`,
          evidence: { roundTripLossBps: lossBps },
        });
      } else if (lossBps >= 1000) {
        riskFlags.push({
          code: "HIGH_ROUNDTRIP_LOSS",
          severity: "HIGH",
          message: `Jupiter SOL->Token->SOL quote round-trip loses ${(lossBps / 100).toFixed(2)}% of capital`,
          evidence: { roundTripLossBps: lossBps },
        });
      }
    } else {
      quoteVerified = true;
      roundTripSim = {
        attempted: true,
        executionType: "QUOTE_ONLY",
        method: "jupiter_v1_quote_only",
        canBuy: true,
        canSell: false,
        roundTripLossBps: 10000,
        estimatedBuyTaxBps: transferFeeBps,
        estimatedSellTaxBps: 10000,
        sellError: "Forward SOL->Token Jupiter quote succeeded, but reverse Token->SOL quote failed",
      };
      riskFlags.push({
        code: "HONEYPOT_NO_SELL_ROUTE",
        severity: "CRITICAL",
        message: "Token can be bought on Jupiter, but has no routable sell quote back to SOL",
      });
    }
  } else {
    checksSkipped.push({
      check: "solana_jupiter_roundtrip_quote",
      reason: "No Jupiter swap route returned for this Solana mint",
    });
    riskFlags.push({
      code: "NO_LIQUID_ROUTE_FOUND",
      severity: "INFO",
      message: "No executable Jupiter swap route found for this Solana mint",
    });
  }

  if (hasActiveTransferHook) {
    checksSkipped.push({
      check: "solana_transfer_hook_execution",
      reason: "Jupiter quotes do not execute custom Token-2022 transferHook bytecode",
    });
  }

  // Standard SPL tokens have deterministic immutable transfer logic in Tokenkeg (so mint+freeze+Jupiter quote IS complete coverage).
  // Token-2022 with custom transferHook cannot be verified by quotes alone.
  const coverage: CoverageReport = {
    complete: quoteVerified && !hasActiveTransferHook && (isCanonical || mintThreat.liveChecked),
    checksExecuted,
    checksSkipped,
  };

  const { verdict, riskScore } = computeVerdict(riskFlags, coverage);

  return {
    verdict,
    riskScore,
    vm: "SVM",
    chain: "solana",
    coverage,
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
