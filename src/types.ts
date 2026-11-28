import { z } from "zod";

export const SupportedChainSchema = z.enum([
  "base",
  "arbitrum",
  "optimism",
  "ethereum",
  "solana",
  "ton",
]);

export const EvmAddressSchema = z
  .string()
  .regex(/^0x[0-9a-fA-F]{40}$/, "Invalid EVM address (expected 0x + 40 hex chars)");

export const HexDataSchema = z
  .string()
  .regex(/^0x[0-9a-fA-F]*$/, "Invalid hex data (expected 0x-prefixed hex)");

export const VerdictSchema = z.enum(["SAFE", "WARN", "BLOCK"]);
export type Verdict = z.infer<typeof VerdictSchema>;

export const RiskSeveritySchema = z.enum(["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]);
export type RiskSeverity = z.infer<typeof RiskSeveritySchema>;

export interface RiskFlag {
  code: string;
  severity: RiskSeverity;
  message: string;
  evidence?: Record<string, unknown>;
}

export interface AssetDelta {
  asset: string;
  symbol?: string;
  decimals?: number;
  /** Signed raw integer delta in base units as decimal string (negative = outflow) */
  deltaRaw: string;
  direction: "IN" | "OUT" | "NONE";
}

export interface ApprovalChange {
  standard: "ERC20" | "ERC721_ALL" | "PERMIT2" | "SPL_DELEGATE" | "SOLANA_AUTHORITY";
  token: string;
  spender: string;
  amountRaw: string;
  isUnlimited: boolean;
  spenderTrusted: boolean;
}

// ============================================================
// 1. POST /v1/tx/preflight
// ============================================================
export const TxPreflightRequestSchema = z.discriminatedUnion("chain", [
  z.object({
    chain: z.enum(["base", "arbitrum", "optimism", "ethereum"]),
    from: EvmAddressSchema,
    to: EvmAddressSchema,
    data: HexDataSchema.default("0x"),
    value: z.string().regex(/^(0x[0-9a-fA-F]+|[0-9]+)$/, "Expected wei as decimal or hex string").default("0"),
    gas: z.string().regex(/^(0x[0-9a-fA-F]+|[0-9]+)$/).optional(),
  }),
  z.object({
    chain: z.literal("solana"),
    /** Base64-encoded serialized Solana transaction (legacy or versioned v0) */
    transactionBase64: z.string().min(16, "Expected base64-encoded Solana transaction"),
    /** Optional signer/owner pubkey to attribute asset deltas to */
    signer: z.string().min(32).max(48).optional(),
  }),
  z.object({
    chain: z.literal("ton"),
    /** Base64-encoded external message BOC (Bag of Cells) */
    bocBase64: z.string().min(16, "Expected base64-encoded TON BOC"),
    /** Optional sender TON address (raw or user-friendly) to attribute value flows to */
    sender: z.string().min(32).max(70).optional(),
    /** Skip signature check when emulating unsigned external messages */
    ignoreSignatureCheck: z.boolean().default(true),
  }),
]);
export type TxPreflightRequest = z.infer<typeof TxPreflightRequestSchema>;

export interface TxPreflightResponse {
  verdict: Verdict;
  riskScore: number; // 0 (safest) .. 100 (most dangerous)
  vm: "EVM" | "SVM" | "TVM";
  chain: string;
  simulation: {
    succeeded: boolean;
    method: string;
    blockNumber?: number;
    gasUsed?: string;
    l1FeeWei?: string;
    totalFeeNative?: string;
    revertReason?: string;
    childFailures?: number;
    latencyMs: number;
  };
  assetDeltas: AssetDelta[];
  approvals: ApprovalChange[];
  riskFlags: RiskFlag[];
  simulatedAt: string;
  staleAfterMs: number;
}

// ============================================================
// 2. POST /v1/token/safety
// ============================================================
export const TokenSafetyRequestSchema = z.object({
  chain: SupportedChainSchema,
  tokenAddress: z.string().min(20).max(80),
  /** Optional test buy size in native units (e.g. "0.01" ETH / "0.05" SOL / "1" TON) */
  testAmountNative: z.string().regex(/^[0-9]+(\.[0-9]+)?$/).optional(),
});
export type TokenSafetyRequest = z.infer<typeof TokenSafetyRequestSchema>;

export interface TokenSafetyResponse {
  verdict: Verdict;
  riskScore: number;
  vm: "EVM" | "SVM" | "TVM";
  chain: string;
  token: {
    address: string;
    symbol?: string;
    name?: string;
    decimals?: number;
    standard?: string;
  };
  market: {
    dex?: string;
    pairAddress?: string;
    quoteToken?: string;
    liquidityUsd?: number;
    priceUsd?: number;
    volume24hUsd?: number;
  };
  roundTripSim: {
    attempted: boolean;
    method: string;
    canBuy: boolean | null;
    canSell: boolean | null;
    /** Realized round-trip loss in basis points (includes DEX fees + slippage + transfer taxes) */
    roundTripLossBps: number | null;
    estimatedBuyTaxBps: number | null;
    estimatedSellTaxBps: number | null;
    buyError?: string;
    sellError?: string;
    blockBuy?: number;
    blockSell?: number;
  };
  authorityAndCode: {
    isContract?: boolean;
    isProxy?: boolean;
    implementation?: string;
    ownerOrAdmin?: string | null;
    isRenounced?: boolean | null;
    dangerousSelectors?: string[];
    solanaMintAuthority?: string | null;
    solanaFreezeAuthority?: string | null;
    solanaToken2022Extensions?: string[];
    tonJettonMintable?: boolean | null;
    tonWalletCodeHash?: string | null;
    tonCanonicalWalletMatch?: boolean | null;
  };
  riskFlags: RiskFlag[];
  simulatedAt: string;
  latencyMs: number;
}

// ============================================================
// 3. POST /v1/address/risk
// ============================================================
export const AddressRiskRequestSchema = z.object({
  chain: SupportedChainSchema,
  address: z.string().min(20).max(80),
});
export type AddressRiskRequest = z.infer<typeof AddressRiskRequestSchema>;

export interface AddressRiskResponse {
  verdict: Verdict;
  riskScore: number;
  vm: "EVM" | "SVM" | "TVM";
  chain: string;
  address: string;
  classification: string;
  details: Record<string, unknown>;
  riskFlags: RiskFlag[];
  checkedAt: string;
  latencyMs: number;
}

// ============================================================
// Deterministic Verdict Scoring Helper
// ============================================================
const SEVERITY_WEIGHT: Record<RiskSeverity, number> = {
  INFO: 0,
  LOW: 10,
  MEDIUM: 25,
  HIGH: 55,
  CRITICAL: 95,
};

export function computeVerdict(flags: RiskFlag[]): { verdict: Verdict; riskScore: number } {
  let score = 0;
  let hasCritical = false;
  let hasHigh = false;
  let hasMedium = false;

  for (const f of flags) {
    score += SEVERITY_WEIGHT[f.severity];
    if (f.severity === "CRITICAL") hasCritical = true;
    else if (f.severity === "HIGH") hasHigh = true;
    else if (f.severity === "MEDIUM") hasMedium = true;
  }

  const riskScore = Math.min(100, score);
  if (hasCritical || riskScore >= 75) return { verdict: "BLOCK", riskScore };
  if (hasHigh || hasMedium || riskScore >= 25) return { verdict: "WARN", riskScore };
  return { verdict: "SAFE", riskScore };
}
