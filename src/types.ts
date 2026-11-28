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

/**
 * Fail-closed 4-state verdict:
 * - SAFE:    All applicable security checks ran AND passed with low/no risk.
 * - WARN:    Real non-critical risk flags detected; inspect before signing.
 * - UNKNOWN: One or more required checks could not run (never fails open to SAFE).
 * - BLOCK:   Confirmed critical risk (revert, honeypot, sanctioned/exploiter, drain, unlimited untrusted approval).
 */
export const VerdictSchema = z.enum(["SAFE", "WARN", "UNKNOWN", "BLOCK"]);
export type Verdict = z.infer<typeof VerdictSchema>;

export const RiskSeveritySchema = z.enum(["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]);
export type RiskSeverity = z.infer<typeof RiskSeveritySchema>;

export interface RiskFlag {
  code: string;
  severity: RiskSeverity;
  message: string;
  evidence?: Record<string, unknown>;
}

export interface CoverageReport {
  /** True ONLY if all core checks for this endpoint and VM executed without degradation */
  complete: boolean;
  checksExecuted: string[];
  /**
   * `structural: true` marks a gap no retry can close (the service has no way to perform this check for this input).
   * Reports that are UNKNOWN because of a structural gap are returned with HTTP 501 and are not charged.
   */
  checksSkipped: Array<{
    check: string;
    reason: string;
    structural?: boolean;
    /** A nice-to-have check whose absence does not, by itself, make coverage incomplete (ignored for billing) */
    supplemental?: boolean;
  }>;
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
  spenderIsContract?: boolean;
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
    /** Optional signer/owner pubkey (auto-extracted from tx fee payer if omitted) */
    signer: z.string().min(32).max(48).optional(),
  }),
  z.object({
    chain: z.literal("ton"),
    /** Base64-encoded external message BOC (Bag of Cells) */
    bocBase64: z.string().min(16, "Expected base64-encoded TON BOC"),
    /** Optional sender TON address (raw '0:...' or friendly 'EQ...'/'UQ...') */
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
  coverage: CoverageReport;
  simulation: {
    succeeded: boolean;
    method: string;
    blockNumber?: number;
    gasUsed?: string;
    traceNodeCount?: number;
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
  /** Optional test buy size in native units (e.g. "0.005" ETH / "0.05" SOL / "1" TON) */
  testAmountNative: z.string().regex(/^[0-9]+(\.[0-9]+)?$/).optional(),
});
export type TokenSafetyRequest = z.infer<typeof TokenSafetyRequestSchema>;

export interface TokenSafetyResponse {
  verdict: Verdict;
  riskScore: number;
  vm: "EVM" | "SVM" | "TVM";
  chain: string;
  coverage: CoverageReport;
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
    quoteTokenAddress?: string;
    liquidityUsd?: number;
    priceUsd?: number;
    volume24hUsd?: number;
  };
  roundTripSim: {
    attempted: boolean;
    /** Distinguishes actual VM execution from DEX price quotes */
    executionType: "LIVE_VM_EXECUTION" | "QUOTE_ONLY" | "CANONICAL_NATIVE" | "SKIPPED";
    method: string;
    canBuy: boolean | null;
    canSell: boolean | null;
    roundTripLossBps: number | null;
    estimatedBuyTaxBps: number | null;
    estimatedSellTaxBps: number | null;
    /** True when the simulation could not use any indexed pool for this token and traded through a generic fallback route */
    viaFallbackRoute?: boolean;
    /** The pool the round trip actually executed in (when it came from the indexer) */
    simulatedPool?: { pairAddress: string; dexId: string; liquidityUsd?: number } | null;
    /**
     * False when the token's main pool (by liquidity) could not be simulated and the round trip ran somewhere much
     * smaller. A trap keyed to the main pool would not show up there, so a clean result is NOT reported as SAFE.
     */
    mainPoolVerified?: boolean;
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
    tonAccountCodeHash?: string | null;
    tonVerificationStatus?: string | null;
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
  coverage: CoverageReport;
  classification: string;
  details: Record<string, unknown>;
  riskFlags: RiskFlag[];
  checkedAt: string;
  latencyMs: number;
}

// ============================================================
// 4. POST /v1/tx/bind — Binding Preflight (On-Chain Post-Conditions + EIP-712 Attestation)
// ============================================================
export const EvmChainSchema = z.enum(["base", "arbitrum", "optimism", "ethereum"]);

export const TxBindRequestSchema = z
  .object({
    chain: EvmChainSchema,
    /** Delegated EIP-7702 EOA, standalone TxFirewallAccount, or Safe wallet address */
    from: EvmAddressSchema,
    /** Underlying target contract to call */
    to: EvmAddressSchema,
    data: HexDataSchema.default("0x"),
    value: z.string().regex(/^(0x[0-9a-fA-F]+|[0-9]+)$/, "Expected wei as decimal or hex string").default("0"),
    gas: z.string().regex(/^(0x[0-9a-fA-F]+|[0-9]+)$/).optional(),
    /** Wrapper mode: 'eip7702' (TxFirewallAccount) or 'safe_guard' (TxFirewallSafeGuard) */
    mode: z.enum(["eip7702", "safe_guard"]).default("eip7702"),
    /** Required when mode='safe_guard': deployed TxFirewallSafeGuard verifyingContract address */
    guardAddress: EvmAddressSchema.optional(),
    /** For eip7702 mode: true wraps executeBound (EIP-712 attested); false wraps owner-only executeWithPostConditions */
    requireAttestation: z.boolean().default(true),
    /** Max slippage allowed on simulated positive inflows (bps, default 100 = 1%) */
    maxSlippageBps: z.number().int().min(0).max(5000).default(100),
    /** Max extra outflow buffer allowed on simulated outflows (bps, default 100 = 1%) */
    maxLossBufferBps: z.number().int().min(0).max(5000).default(100),
    /** Validity window for attestation & post-conditions in seconds (default 60s, max 600s) */
    ttlSeconds: z.number().int().min(10).max(600).default(60),
    /** Max block drift from simulated block (0 disables maxBlock cap; default 15 on L2, 5 on Ethereum) */
    maxBlockDrift: z.number().int().min(0).max(300).optional(),
    /** Extra ERC-20 tokens whose balances must NOT decrease (minDelta >= 0) during execution */
    protectedTokens: z.array(EvmAddressSchema).max(16).default([]),
    /** Optional explicit nonce override; if omitted, reads on-chain nonce() / attestNonce() */
    nonce: z.string().regex(/^[0-9]+$/).optional(),
    /** Allow binding a WARN verdict (still strictly refuses BLOCK and UNKNOWN) */
    allowWarn: z.boolean().default(false),
  })
  .superRefine((val, ctx) => {
    if (val.mode === "safe_guard" && !val.guardAddress) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["guardAddress"],
        message: "guardAddress is required when mode='safe_guard'",
      });
    }
  });
export type TxBindRequest = z.infer<typeof TxBindRequestSchema>;

export interface SerializedBalanceRule {
  token: string;
  symbol?: string;
  /** Signed decimal string: +X = receive >= X, -Y = lose <= Y, 0 = no net loss */
  minDelta: string;
}

export interface SerializedApprovalRule {
  token: string;
  spender: string;
  maxAllowance: string;
}

export interface SerializedNftApprovalRule {
  collection: string;
  operator: string;
  mustBeRevoked: boolean;
}

export interface SerializedPostConditions {
  deadline: string;
  maxBlock: string;
  nonce: string;
  balances: SerializedBalanceRule[];
  approvals: SerializedApprovalRule[];
  nftApprovals: SerializedNftApprovalRule[];
}

export interface TxBindResponse {
  bound: boolean;
  refusedReason?: string;
  mode: "eip7702" | "safe_guard";
  chain: string;
  chainId: number;
  verdict: Verdict;
  preflight: TxPreflightResponse;
  postConditions: SerializedPostConditions | null;
  attestation: {
    attester: string;
    ephemeralDevKey: boolean;
    verifyingContract: string;
    domainName: "TxFirewallAccount" | "TxFirewallSafeGuard";
    domainVersion: "1";
    postConditionsHash?: string;
    digest: string;
    signature: string;
    expiresAt: string;
  } | null;
  wrappedTx: {
    to: string;
    data: string;
    value: string;
    entrypoint: "executeBound" | "executeWithPostConditions" | "armAttestation";
    note: string;
  } | null;
  safeExecution?: {
    safe: string;
    to: string;
    value: string;
    data: string;
    operation: 0;
    balanceRuleCount: number;
    approvalRuleCount: number;
  };
}

// ============================================================
// 5. POST /v1/watch/lease — Continuous Post-Trade Watch Leases
// ============================================================
export const WatchLeaseCreateSchema = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("token"),
    chain: EvmChainSchema,
    wallet: EvmAddressSchema,
    tokenAddress: EvmAddressSchema,
    /** Optional raw token balance hint used for sizing emergency exit calldata if wallet balance is not yet settled */
    holderBalanceHint: z.string().regex(/^[0-9]+$/).optional(),
    /** Lease duration in hours for standard $0.02 lease (1..24h, default 24h) */
    durationHours: z.number().int().min(1).max(24).default(24),
    /** Background check cadence in seconds (300..3600, default 300s = 5 min; max 288 checks per $0.02 lease) */
    checkIntervalSec: z.number().int().min(300).max(3600).default(300),
    /** Optional HTTPS webhook URL for HMAC-SHA256 signed push alerts */
    webhookUrl: z.string().url().optional(),
  }),
  z.object({
    kind: z.literal("approval"),
    chain: EvmChainSchema,
    wallet: EvmAddressSchema,
    tokenAddress: EvmAddressSchema,
    spender: EvmAddressSchema,
    /** Lease duration in hours for standard $0.02 lease (1..24h, default 24h) */
    durationHours: z.number().int().min(1).max(24).default(24),
    /** Background check cadence in seconds (300..3600, default 300s = 5 min; max 288 checks per $0.02 lease) */
    checkIntervalSec: z.number().int().min(300).max(3600).default(300),
    /** Optional HTTPS webhook URL for HMAC-SHA256 signed push alerts */
    webhookUrl: z.string().url().optional(),
  }),
]);
export type WatchLeaseCreateRequest = z.infer<typeof WatchLeaseCreateSchema>;

export interface ReadyToSignTx {
  to: string;
  data: string;
  value: string;
  description: string;
}

export interface EmergencyAction {
  action: "REVOKE_ERC20_APPROVAL" | "EMERGENCY_EXIT_SWAP";
  chain: string;
  wallet: string;
  /** True only if live pre-attachment simulation confirmed the transaction succeeds right now */
  simulated: boolean;
  /** True if the exit/revoke is currently executable (false when token cannot be sold or simulation reverted) */
  exitExecutable: boolean;
  expectedOutRaw?: string;
  minOutRaw?: string;
  slippageBps?: number;
  deadlineUnix?: number;
  transactions: ReadyToSignTx[];
  note: string;
}

export interface WatchAlert {
  id: string;
  leaseId: string;
  createdAt: string;
  severity: "HIGH" | "CRITICAL";
  code: string;
  message: string;
  evidence: Record<string, unknown>;
  emergencyTx: EmergencyAction;
  webhookDelivered: boolean;
}

export interface WatchLeaseRecord {
  id: string;
  kind: "token" | "approval";
  chain: string;
  wallet: string;
  tokenAddress: string;
  spender?: string;
  status: "ACTIVE" | "ALERTED" | "EXPIRED" | "CANCELLED";
  checkIntervalSec: number;
  createdAt: string;
  expiresAt: string;
  lastCheckedAt: string | null;
  baseline: Record<string, unknown>;
  latest: Record<string, unknown> | null;
  alerts: WatchAlert[];
}

export interface WatchLeaseCreateResponse {
  lease: WatchLeaseRecord;
  pollToken: string;
  /** Returned ONCE on creation when webhookUrl is configured; verify X-TxFirewall-Signature HMAC-SHA256! */
  webhookSecret?: string;
  pollUrl: string;
  checkUrl: string;
}

// ============================================================
// Fail-Closed Verdict Scoring Helper
// ============================================================
const SEVERITY_WEIGHT: Record<RiskSeverity, number> = {
  INFO: 0,
  LOW: 10,
  MEDIUM: 25,
  HIGH: 55,
  CRITICAL: 95,
};

export function computeVerdict(
  flags: RiskFlag[],
  coverage?: CoverageReport
): { verdict: Verdict; riskScore: number } {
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

  // FAIL CLOSED: never emit SAFE when required checks were skipped or could not run
  if (coverage && !coverage.complete) {
    return { verdict: "UNKNOWN", riskScore };
  }

  return { verdict: "SAFE", riskScore };
}
