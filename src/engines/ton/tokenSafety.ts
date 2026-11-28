import { APP_CONFIG } from "../../config.ts";
import {
  computeVerdict,
  type CoverageReport,
  type RiskFlag,
  type TokenSafetyResponse,
} from "../../types.ts";
import { normalizeTonRawAddress, tonApiFetch } from "./preflight.ts";

const PTON_STONFI = "EQCM3B12QK1e4yZSf8GtBRT0aLMNyEsBc_DhVfRRtOEffLez";

interface TonJettonInfo {
  mintable: boolean;
  total_supply: string;
  admin?: { address: string; name?: string; is_scam?: boolean };
  metadata?: {
    address: string;
    name?: string;
    symbol?: string;
    decimals?: string;
  };
  verification?: "whitelist" | "blacklist" | "none" | string;
  holders_count?: number;
}

interface TonAccountRaw {
  address: string;
  status: string;
  code_hash?: string;
  interfaces?: string[];
  is_scam?: boolean;
}

interface StonfiAssetResponse {
  asset?: {
    contract_address: string;
    symbol?: string;
    display_name?: string;
    decimals?: number;
    dex_usd_price?: string;
    blacklisted?: boolean;
    community?: boolean;
    deprecated?: boolean;
  };
}

interface StonfiSimResponse {
  offer_address: string;
  ask_address: string;
  offer_units: string;
  ask_units: string;
  min_ask_units: string;
  price_impact: string;
  fee_percent: string;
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

async function stonfiSimulateSwap(
  offerAddress: string,
  askAddress: string,
  units: string
): Promise<StonfiSimResponse | null> {
  try {
    const qs = new URLSearchParams({
      offer_address: offerAddress,
      ask_address: askAddress,
      units,
      slippage_tolerance: "0.05",
    });
    const res = await fetch(`${APP_CONFIG.stonfiApiUrl}/v1/swap/simulate?${qs.toString()}`, {
      method: "POST",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(Math.min(APP_CONFIG.simTimeoutMs, 4000)),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as StonfiSimResponse;
    if (!json.ask_units || BigInt(json.ask_units) <= 0n) return null;
    return json;
  } catch {
    return null;
  }
}

async function fetchTonDexPair(jettonAddress: string): Promise<DexScreenerPair | null> {
  try {
    const targetRaw = normalizeTonRawAddress(jettonAddress);
    const res = await fetch(`https://api.dexscreener.com/latest/dex/tokens/${encodeURIComponent(jettonAddress)}`, {
      signal: AbortSignal.timeout(Math.min(APP_CONFIG.simTimeoutMs, 4000)),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as { pairs?: DexScreenerPair[] };
    const pairs = (json.pairs ?? []).filter((p) => {
      if (p.chainId.toLowerCase() !== "ton") return false;
      if (p.baseToken.address === jettonAddress) return true;
      const baseRaw = normalizeTonRawAddress(p.baseToken.address);
      return Boolean(targetRaw && baseRaw && baseRaw === targetRaw);
    });
    pairs.sort((a, b) => (b.liquidity?.usd ?? 0) - (a.liquidity?.usd ?? 0));
    return pairs[0] ?? null;
  } catch {
    return null;
  }
}

export async function runTonTokenSafety(params: {
  tokenAddress: string;
  testAmountNative?: string;
}): Promise<TokenSafetyResponse> {
  const startedAt = performance.now();
  const jetton = params.tokenAddress;
  const riskFlags: RiskFlag[] = [];
  const checksExecuted: string[] = [];
  const checksSkipped: CoverageReport["checksSkipped"] = [];

  if (!normalizeTonRawAddress(jetton)) {
    throw new Error(`Invalid TON Jetton address: ${jetton}`);
  }

  const testTon = Number(params.testAmountNative ?? "1");
  const testNanoTon = BigInt(Math.max(100_000_000, Math.round(testTon * 1e9)));

  const [jettonInfo, rawAcct, stonfiAsset, pair, buySim] = await Promise.all([
    tonApiFetch<TonJettonInfo>(`/v2/jettons/${encodeURIComponent(jetton)}`).catch(() => null),
    tonApiFetch<TonAccountRaw>(`/v2/accounts/${encodeURIComponent(jetton)}`).catch(() => null),
    fetch(`${APP_CONFIG.stonfiApiUrl}/v1/assets/${encodeURIComponent(jetton)}`, {
      signal: AbortSignal.timeout(Math.min(APP_CONFIG.simTimeoutMs, 4000)),
    })
      .then((r) => (r.ok ? (r.json() as Promise<StonfiAssetResponse>) : null))
      .catch(() => null),
    fetchTonDexPair(jetton),
    stonfiSimulateSwap(PTON_STONFI, jetton, testNanoTon.toString()),
  ]);

  checksExecuted.push("tonapi_jetton_master_inspect");
  if (rawAcct) checksExecuted.push("tonapi_account_state");

  if (!jettonInfo) {
    riskFlags.push({
      code: "INVALID_TON_JETTON",
      severity: "CRITICAL",
      message: `Address ${jetton} could not be resolved as an active TON Jetton Master`,
    });
    const coverage: CoverageReport = { complete: true, checksExecuted, checksSkipped };
    const { verdict, riskScore } = computeVerdict(riskFlags, coverage);
    return {
      verdict,
      riskScore,
      vm: "TVM",
      chain: "ton",
      coverage,
      token: { address: jetton, standard: "NONE" },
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

  // 1. Verification / Blacklist / Scam Flags
  if (jettonInfo.verification === "blacklist" || stonfiAsset?.asset?.blacklisted || rawAcct?.is_scam) {
    riskFlags.push({
      code: "TON_JETTON_BLACKLISTED_OR_SCAM",
      severity: "CRITICAL",
      message: "Jetton is flagged as blacklisted or SCAM by TonAPI / STON.fi",
      evidence: {
        tonapiVerification: jettonInfo.verification,
        stonfiBlacklisted: stonfiAsset?.asset?.blacklisted,
      },
    });
  }

  // 2. Jetton Master Admin & Mintability Checks
  const adminAddr = jettonInfo.admin?.address ?? null;
  const isZeroAdmin = !adminAddr || /^0:0{64}$/.test(adminAddr);
  const isRenounced = isZeroAdmin && !jettonInfo.mintable;
  const isWhitelisted = jettonInfo.verification === "whitelist";

  if (jettonInfo.admin?.is_scam) {
    riskFlags.push({
      code: "TON_JETTON_SCAM_ADMIN",
      severity: "CRITICAL",
      message: `Jetton Master admin (${adminAddr}) is flagged as SCAM`,
    });
  } else if (jettonInfo.mintable && !isZeroAdmin && !isWhitelisted) {
    riskFlags.push({
      code: "TON_JETTON_MINTABLE_WITH_ACTIVE_ADMIN",
      severity: "MEDIUM",
      message: `Unverified Jetton is mintable with active admin (${adminAddr}) — supply dilution or metadata/code rug possible`,
      evidence: { admin: adminAddr, mintable: true },
    });
  } else if (jettonInfo.mintable && isWhitelisted) {
    riskFlags.push({
      code: "TON_WHITELISTED_MINTABLE_ASSET",
      severity: "INFO",
      message: "Jetton is TonAPI-whitelisted (e.g., canonical stablecoin/bridge asset) with managed minting",
    });
  }

  // 3. Liquidity Check
  const liqUsd = pair?.liquidity?.usd;
  if (liqUsd !== undefined && liqUsd < 2000) {
    riskFlags.push({
      code: "EXTREMELY_LOW_LIQUIDITY",
      severity: "HIGH",
      message: `Top TON DEX pool liquidity is only $${liqUsd.toFixed(0)}`,
    });
  } else if (liqUsd !== undefined && liqUsd < 10000) {
    riskFlags.push({
      code: "LOW_LIQUIDITY",
      severity: "MEDIUM",
      message: `Top TON DEX pool liquidity is $${liqUsd.toFixed(0)}`,
    });
  }

  // 4. STON.fi Forward + Reverse Pool Quote (honestly labeled QUOTE_ONLY — does not execute custom TVM Jetton wallet bytecode)
  let roundTripSim: TokenSafetyResponse["roundTripSim"] = {
    attempted: false,
    executionType: "SKIPPED",
    method: "stonfi_v1_pool_quote",
    canBuy: null,
    canSell: null,
    roundTripLossBps: null,
    estimatedBuyTaxBps: null,
    estimatedSellTaxBps: null,
  };
  let quoteVerified = false;

  if (buySim && BigInt(buySim.ask_units) > 0n) {
    checksExecuted.push("ton_stonfi_roundtrip_quote");
    const sellSim = await stonfiSimulateSwap(jetton, PTON_STONFI, buySim.ask_units);
    if (sellSim && BigInt(sellSim.ask_units) > 0n) {
      quoteVerified = true;
      const returnedNanoTon = BigInt(sellSim.ask_units);
      const lossBps =
        returnedNanoTon >= testNanoTon
          ? 0
          : Number(((testNanoTon - returnedNanoTon) * 10000n) / testNanoTon);

      roundTripSim = {
        attempted: true,
        executionType: "QUOTE_ONLY",
        method: "stonfi_v1_pool_quote",
        canBuy: true,
        canSell: true,
        roundTripLossBps: lossBps,
        estimatedBuyTaxBps: null,
        estimatedSellTaxBps: null,
      };
      if (lossBps >= 3000) {
        riskFlags.push({
          code: "EXTREME_ROUNDTRIP_LOSS",
          severity: "CRITICAL",
          message: `STON.fi TON->Jetton->TON quote round-trip loses ${(lossBps / 100).toFixed(2)}% of capital`,
          evidence: { roundTripLossBps: lossBps },
        });
      } else if (lossBps >= 1000) {
        riskFlags.push({
          code: "HIGH_ROUNDTRIP_LOSS",
          severity: "HIGH",
          message: `STON.fi TON->Jetton->TON quote round-trip loses ${(lossBps / 100).toFixed(2)}% of capital`,
          evidence: { roundTripLossBps: lossBps },
        });
      }
    } else {
      quoteVerified = true;
      roundTripSim = {
        attempted: true,
        executionType: "QUOTE_ONLY",
        method: "stonfi_v1_pool_quote",
        canBuy: true,
        canSell: false,
        roundTripLossBps: 10000,
        estimatedBuyTaxBps: null,
        estimatedSellTaxBps: 10000,
        sellError: "STON.fi buy quote succeeded, but reverse Jetton->TON sell quote failed",
      };
      riskFlags.push({
        code: "HONEYPOT_NO_SELL_ROUTE",
        severity: "CRITICAL",
        message: "Jetton has a STON.fi buy route, but reverse sell quote failed",
      });
    }
  } else {
    checksSkipped.push({
      check: "ton_stonfi_roundtrip_quote",
      reason: "No active STON.fi pool quote found for this TON Jetton",
    });
    riskFlags.push({
      code: "NO_LIQUID_ROUTE_FOUND",
      severity: "INFO",
      message: "No active STON.fi swap route found for this TON Jetton",
    });
  }

  // Honest coverage: unverified/non-whitelisted TON Jettons can hide honeypot logic inside custom Jetton Wallet TVM code
  // which pool price quotes cannot execute! Flag that transparently so unwhitelisted Jettons never falsely claim complete TVM bytecode verification.
  if (!isWhitelisted) {
    checksSkipped.push({
      check: "ton_custom_jetton_wallet_tvm_exec",
      reason: "STON.fi pool quotes verify AMM routing but do not execute arbitrary custom TEP-74 Jetton Wallet TVM bytecode",
      structural: true,
    });
  }

  const coverage: CoverageReport = {
    complete: quoteVerified && isWhitelisted,
    checksExecuted,
    checksSkipped,
  };

  const { verdict, riskScore } = computeVerdict(riskFlags, coverage);
  const decimals = jettonInfo.metadata?.decimals
    ? Number(jettonInfo.metadata.decimals)
    : stonfiAsset?.asset?.decimals;

  return {
    verdict,
    riskScore,
    vm: "TVM",
    chain: "ton",
    coverage,
    token: {
      address: jetton,
      symbol: jettonInfo.metadata?.symbol ?? stonfiAsset?.asset?.symbol ?? pair?.baseToken.symbol,
      name: jettonInfo.metadata?.name ?? stonfiAsset?.asset?.display_name ?? pair?.baseToken.name,
      decimals,
      standard: "TEP-74 Jetton",
    },
    market: {
      dex: pair?.dexId ?? (buySim ? "stonfi" : undefined),
      pairAddress: pair?.pairAddress,
      quoteToken: pair?.quoteToken.symbol ?? (buySim ? "TON" : undefined),
      liquidityUsd: liqUsd,
      priceUsd: pair?.priceUsd
        ? Number(pair.priceUsd)
        : stonfiAsset?.asset?.dex_usd_price
          ? Number(stonfiAsset.asset.dex_usd_price)
          : undefined,
      volume24hUsd: pair?.volume?.h24,
    },
    roundTripSim,
    authorityAndCode: {
      isContract: rawAcct?.status === "active",
      ownerOrAdmin: isZeroAdmin ? null : adminAddr,
      isRenounced,
      tonJettonMintable: jettonInfo.mintable,
      tonAccountCodeHash: rawAcct?.code_hash ?? null,
      tonVerificationStatus: jettonInfo.verification ?? null,
    },
    riskFlags,
    simulatedAt: new Date().toISOString(),
    latencyMs: Math.round(performance.now() - startedAt),
  };
}
