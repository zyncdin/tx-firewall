import { Database } from "bun:sqlite";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { encodeFunctionData, getAddress, keccak256, parseAbi, type Hex } from "viem";
import { APP_CONFIG, EVM_CHAINS, type EvmChain } from "../config.ts";
import { ethCallRaw, ethGetCode, ethSimulateV1, resolveEvmProxy } from "../engines/evm/rpc.ts";
import { runEvmTokenSafety } from "../engines/evm/tokenSafety.ts";
import type {
  EmergencyAction,
  ReadyToSignTx,
  RiskFlag,
  WatchAlert,
  WatchLeaseCreateRequest,
  WatchLeaseCreateResponse,
  WatchLeaseRecord,
} from "../types.ts";
import { checkEvmThreatIntel } from "./threatIntel.ts";

const ERC20_WATCH_ABI = parseAbi([
  "function balanceOf(address owner) view returns (uint256)",
  "function allowance(address owner, address spender) view returns (uint256)",
  "function approve(address spender, uint256 amount) returns (bool)",
]);

const UNISWAP_V2_EXIT_ABI = parseAbi([
  "function swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline)",
]);

const UNISWAP_V3_EXIT_ABI = parseAbi([
  "function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96)) payable returns (uint256 amountOut)",
]);

const UNISWAP_V3_POOL_FEE_ABI = parseAbi(["function fee() view returns (uint24)"]);

const SOLIDLY_V2_EXIT_ABI = parseAbi([
  "function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline) returns (uint256[] amounts)",
]);

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const EMERGENCY_SLIPPAGE_BPS = 1000; // 10% emergency exit floor (never blind 0 when quotable!)
const EXIT_DEADLINE_SEC = 1800; // 30 min window (plus refreshed on poll if stale)

export interface TokenWatchSnapshot {
  kind: "token";
  checkedAt: string;
  verdict: string;
  isProxy: boolean;
  implementation: string | null;
  ownerOrAdmin: string | null;
  canSell: boolean | null;
  estimatedSellTaxBps: number | null;
  liquidityUsd: number | null;
  dex: string | null;
  pairAddress: string | null;
  quoteToken: string | null;
  holderBalanceRaw: string;
  /**
   * The specific pool this lease watches for liquidity pulls, measured ON-CHAIN (quote-token balance held by the
   * pool contract). The baseline pins the pool; every later check re-measures that same pool, so a change in which
   * pool an indexer ranks "best" can neither hide a real pull nor fake one.
   */
  watchedPool?: { pairAddress: string; quoteTokenAddress: string; quoteReserveRaw: string } | null;
}

export interface ApprovalWatchSnapshot {
  kind: "approval";
  checkedAt: string;
  allowanceRaw: string;
  spenderCodeHash: string;
  spenderIsProxy: boolean;
  spenderImplementation: string | null;
  spenderThreatCodes: string[];
}

export type WatchSnapshot = TokenWatchSnapshot | ApprovalWatchSnapshot;

export type SnapshotProvider = (params: {
  kind: "token" | "approval";
  chain: EvmChain;
  wallet: `0x${string}`;
  tokenAddress: `0x${string}`;
  spender?: `0x${string}`;
  /** Pool pinned by the lease baseline; when present the provider must measure THIS pool, not today's best pool */
  pinnedPool?: { pairAddress: string; quoteTokenAddress: string } | null;
}) => Promise<WatchSnapshot>;

export interface WatchLeaseManagerOptions {
  dbPath?: string;
  allowLocalWebhooks?: boolean;
  snapshotProvider?: SnapshotProvider;
  minManualCheckIntervalMs?: number;
  /** Disable live RPC simulation of emergency exit txs (useful in pure unit tests with fake addresses) */
  skipEmergencySimulation?: boolean;
}

/**
 * Computes HMAC-SHA256 webhook signature matching `X-TxFirewall-Signature: t=<ts>,v1=<hex>`.
 */
export function signWebhookPayload(secret: string, timestampSec: number, rawBody: string): string {
  const mac = createHmac("sha256", secret).update(`${timestampSec}.${rawBody}`).digest("hex");
  return `t=${timestampSec},v1=${mac}`;
}

export function verifyWebhookSignature(
  secret: string,
  headerValue: string,
  rawBody: string,
  maxSkewSec = 300
): boolean {
  const m = headerValue.match(/^t=(\d+),v1=([0-9a-f]{64})$/i);
  if (!m) return false;
  const ts = Number(m[1]);
  if (Math.abs(Math.floor(Date.now() / 1000) - ts) > maxSkewSec) return false;
  const expected = createHmac("sha256", secret).update(`${ts}.${rawBody}`).digest("hex");
  const a = Buffer.from(m[2]!.toLowerCase(), "hex");
  const b = Buffer.from(expected, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Validates user-provided webhook URLs against SSRF (blocks non-HTTPS, private IPs, localhost, link-local, metadata endpoints).
 */
export function validateWebhookUrl(rawUrl: string, allowLocalWebhooks = false): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid webhookUrl");
  }

  if (parsed.username || parsed.password) {
    throw new Error("Invalid webhookUrl: embedded credentials are forbidden");
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (allowLocalWebhooks && (host === "127.0.0.1" || host === "localhost" || host === "::1")) {
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("Invalid webhookUrl protocol");
    }
    return parsed.toString();
  }

  if (parsed.protocol !== "https:") {
    throw new Error("Invalid webhookUrl: HTTPS is required");
  }

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal" ||
    host === "::1" ||
    host === "0:0:0:0:0:0:0:1"
  ) {
    throw new Error("Invalid webhookUrl: loopback or internal hostname is forbidden");
  }

  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    const blocked =
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224;
    if (blocked) {
      throw new Error("Invalid webhookUrl: private or reserved IPv4 address is forbidden");
    }
  }

  if (host.includes(":")) {
    if (
      host === "::" ||
      host.startsWith("fc") ||
      host.startsWith("fd") ||
      host.startsWith("fe8") ||
      host.startsWith("fe9") ||
      host.startsWith("fea") ||
      host.startsWith("feb") ||
      host.startsWith("::ffff:")
    ) {
      throw new Error("Invalid webhookUrl: private or reserved IPv6 address is forbidden");
    }
  }

  return parsed.toString();
}

async function readUint256Call(chain: EvmChain, token: `0x${string}`, data: Hex): Promise<bigint> {
  const raw = await ethCallRaw(chain, token, data);
  if (!raw || raw === "0x" || raw.length < 66) return 0n;
  try {
    return BigInt(raw.slice(0, 66));
  } catch {
    return 0n;
  }
}

const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;

/** Quote-token balance held by a pool contract: an on-chain liquidity measure that needs no indexer. */
async function readPoolQuoteReserve(
  chain: EvmChain,
  pool: { pairAddress: string; quoteTokenAddress: string } | null | undefined
): Promise<{ pairAddress: string; quoteTokenAddress: string; quoteReserveRaw: string } | null> {
  if (!pool || !EVM_ADDR_RE.test(pool.pairAddress) || !EVM_ADDR_RE.test(pool.quoteTokenAddress)) return null;
  const raw = await ethCallRaw(
    chain,
    pool.quoteTokenAddress,
    encodeFunctionData({ abi: ERC20_WATCH_ABI, functionName: "balanceOf", args: [pool.pairAddress as `0x${string}`] })
  );
  if (!raw || raw === "0x" || raw.length < 66) return null;
  try {
    return {
      pairAddress: pool.pairAddress,
      quoteTokenAddress: pool.quoteTokenAddress,
      quoteReserveRaw: BigInt(raw.slice(0, 66)).toString(),
    };
  } catch {
    return null;
  }
}

export async function defaultSnapshotProvider(params: {
  kind: "token" | "approval";
  chain: EvmChain;
  wallet: `0x${string}`;
  tokenAddress: `0x${string}`;
  spender?: `0x${string}`;
  pinnedPool?: { pairAddress: string; quoteTokenAddress: string } | null;
}): Promise<WatchSnapshot> {
  const checkedAt = new Date().toISOString();

  if (params.kind === "approval") {
    const spender = params.spender!;
    const allowanceData = encodeFunctionData({
      abi: ERC20_WATCH_ABI,
      functionName: "allowance",
      args: [params.wallet, spender],
    });

    const [allowanceRaw, spenderCode, threat] = await Promise.all([
      readUint256Call(params.chain, params.tokenAddress, allowanceData),
      ethGetCode(params.chain, spender).catch(() => "0x" as Hex),
      checkEvmThreatIntel(params.chain, spender),
    ]);

    const proxy =
      spenderCode !== "0x" && spenderCode.length > 2
        ? await resolveEvmProxy(params.chain, spender, spenderCode)
        : { isProxy: false };

    const threatCodes = threat.flags
      .filter((f: RiskFlag) => f.severity === "CRITICAL" || f.severity === "HIGH")
      .map((f: RiskFlag) => f.code);

    return {
      kind: "approval",
      checkedAt,
      allowanceRaw: allowanceRaw.toString(),
      spenderCodeHash: keccak256(spenderCode),
      spenderIsProxy: proxy.isProxy,
      spenderImplementation: proxy.implementation ?? null,
      spenderThreatCodes: Array.from(new Set(threatCodes)),
    };
  }

  const balData = encodeFunctionData({
    abi: ERC20_WATCH_ABI,
    functionName: "balanceOf",
    args: [params.wallet],
  });

  const [safety, holderBalance] = await Promise.all([
    runEvmTokenSafety({ chain: params.chain, tokenAddress: params.tokenAddress }),
    readUint256Call(params.chain, params.tokenAddress, balData),
  ]);

  // Measure the pool pinned by the baseline; on the baseline itself, pin today's best pool
  const watchedPool = await readPoolQuoteReserve(
    params.chain,
    params.pinnedPool ??
      (safety.market.pairAddress && safety.market.quoteTokenAddress
        ? { pairAddress: safety.market.pairAddress, quoteTokenAddress: safety.market.quoteTokenAddress }
        : null)
  );

  return {
    kind: "token",
    checkedAt,
    watchedPool,
    verdict: safety.verdict,
    isProxy: Boolean(safety.authorityAndCode.isProxy),
    implementation: safety.authorityAndCode.implementation ?? null,
    ownerOrAdmin: safety.authorityAndCode.ownerOrAdmin ?? null,
    canSell: safety.roundTripSim.canSell,
    estimatedSellTaxBps: safety.roundTripSim.estimatedSellTaxBps,
    liquidityUsd: safety.market.liquidityUsd ?? null,
    dex: safety.market.dex ?? null,
    pairAddress: safety.market.pairAddress ?? null,
    quoteToken: safety.market.quoteToken ?? null,
    holderBalanceRaw: holderBalance.toString(),
  };
}

export async function buildEmergencyRevokeAction(
  chain: EvmChain,
  wallet: `0x${string}`,
  tokenAddress: `0x${string}`,
  spender: `0x${string}`,
  skipSimulation = false
): Promise<EmergencyAction> {
  const data = encodeFunctionData({
    abi: ERC20_WATCH_ABI,
    functionName: "approve",
    args: [spender, 0n],
  });

  let simulated = false;
  let exitExecutable = true;
  if (!skipSimulation) {
    try {
      const sim = await ethSimulateV1(chain, {
        blockStateCalls: [{ calls: [{ from: wallet, to: tokenAddress, data, value: "0x0" }] }],
        traceTransfers: false,
        validation: false,
      });
      simulated = true;
      exitExecutable = sim.blocks[0]?.calls?.[0]?.status === "0x1";
    } catch {
      simulated = false;
    }
  }

  return {
    action: "REVOKE_ERC20_APPROVAL",
    chain,
    wallet,
    simulated,
    exitExecutable,
    transactions: [
      {
        to: tokenAddress,
        data,
        value: "0",
        description: `Revoke ERC-20 allowance on ${tokenAddress} for spender ${spender} (sets allowance to 0)`,
      },
    ],
    note: simulated
      ? exitExecutable
        ? "Simulated against live chain state and confirmed executable. Sign and broadcast immediately."
        : "WARNING: Live simulation of approve(spender, 0) reverted on this token contract."
      : "ERC-20 revocation transaction. Re-simulate via /v1/tx/preflight before broadcasting.",
  };
}

async function detectV3PoolFee(chain: EvmChain, pairAddress: string | null | undefined): Promise<number> {
  if (!pairAddress || !/^0x[0-9a-fA-F]{40}$/.test(pairAddress)) return 3000;
  try {
    const raw = await ethCallRaw(
      chain,
      pairAddress,
      encodeFunctionData({ abi: UNISWAP_V3_POOL_FEE_ABI, functionName: "fee" })
    );
    if (raw && raw !== "0x" && raw.length >= 66) {
      const fee = Number(BigInt(raw.slice(0, 66)));
      if (fee > 0 && fee <= 100_000) return fee;
    }
  } catch {
    // fallback
  }
  return 3000;
}

export async function buildEmergencyExitAction(params: {
  chain: EvmChain;
  wallet: `0x${string}`;
  tokenAddress: `0x${string}`;
  amountRaw: bigint;
  dex?: string | null;
  pairAddress?: string | null;
  canSell?: boolean | null;
  skipSimulation?: boolean;
}): Promise<EmergencyAction> {
  const cfg = EVM_CHAINS[params.chain];
  const amountIn = params.amountRaw > 0n ? params.amountRaw : 1n;
  const deadlineSec = Math.floor(Date.now() / 1000) + EXIT_DEADLINE_SEC;
  const deadline = BigInt(deadlineSec);
  const dexLower = (params.dex ?? "").toLowerCase();

  const encodeSwap = (minOut: bigint, v3Fee: number): { router: `0x${string}`; data: Hex; routeLabel: string } => {
    if (dexLower.includes("aerodrome") && cfg.routers.aerodromeV2 && cfg.routers.aerodromeV2Factory) {
      return {
        router: cfg.routers.aerodromeV2,
        routeLabel: "Aerodrome V2",
        data: encodeFunctionData({
          abi: SOLIDLY_V2_EXIT_ABI,
          functionName: "swapExactTokensForTokens",
          args: [
            amountIn,
            minOut,
            [{ from: params.tokenAddress, to: cfg.weth, stable: false, factory: cfg.routers.aerodromeV2Factory }],
            params.wallet,
            deadline,
          ],
        }),
      };
    }
    if (dexLower.includes("velodrome") && cfg.routers.velodromeV2 && cfg.routers.velodromeV2Factory) {
      return {
        router: cfg.routers.velodromeV2,
        routeLabel: "Velodrome V2",
        data: encodeFunctionData({
          abi: SOLIDLY_V2_EXIT_ABI,
          functionName: "swapExactTokensForTokens",
          args: [
            amountIn,
            minOut,
            [{ from: params.tokenAddress, to: cfg.weth, stable: false, factory: cfg.routers.velodromeV2Factory }],
            params.wallet,
            deadline,
          ],
        }),
      };
    }
    if (cfg.routers.uniswapV2 && (dexLower.includes("v2") || !cfg.routers.uniswapV3)) {
      return {
        router: cfg.routers.uniswapV2,
        routeLabel: "Uniswap V2 (fee-on-transfer safe)",
        data: encodeFunctionData({
          abi: UNISWAP_V2_EXIT_ABI,
          functionName: "swapExactTokensForTokensSupportingFeeOnTransferTokens",
          args: [amountIn, minOut, [params.tokenAddress, cfg.weth], params.wallet, deadline],
        }),
      };
    }
    if (cfg.routers.uniswapV3) {
      return {
        router: cfg.routers.uniswapV3,
        routeLabel: `Uniswap V3 SwapRouter02 (fee=${v3Fee})`,
        data: encodeFunctionData({
          abi: UNISWAP_V3_EXIT_ABI,
          functionName: "exactInputSingle",
          args: [
            {
              tokenIn: params.tokenAddress,
              tokenOut: cfg.weth,
              fee: v3Fee,
              recipient: params.wallet,
              amountIn,
              amountOutMinimum: minOut,
              sqrtPriceLimitX96: 0n,
            },
          ],
        }),
      };
    }
    return {
      router: cfg.routers.uniswapV2!,
      routeLabel: "Uniswap V2",
      data: encodeFunctionData({
        abi: UNISWAP_V2_EXIT_ABI,
        functionName: "swapExactTokensForTokensSupportingFeeOnTransferTokens",
        args: [amountIn, minOut, [params.tokenAddress, cfg.weth], params.wallet, deadline],
      }),
    };
  };

  // If token already failed sell simulation (honeypot activated!), be 100% honest: do NOT pretend exit will succeed!
  if (params.canSell === false) {
    return {
      action: "EMERGENCY_EXIT_SWAP",
      chain: params.chain,
      wallet: params.wallet,
      simulated: true,
      exitExecutable: false,
      deadlineUnix: deadlineSec,
      transactions: [],
      note: "Sell simulation FAILED (honeypot / trading pause active). Refusing to emit unexecutable amountOutMinimum=0 swap calldata; monitor for unpause or inspect contract before signing.",
    };
  }

  const v3Fee = params.skipSimulation ? 3000 : await detectV3PoolFee(params.chain, params.pairAddress);
  const probeSwap = encodeSwap(0n, v3Fee);
  const approveData = encodeFunctionData({
    abi: ERC20_WATCH_ABI,
    functionName: "approve",
    args: [probeSwap.router, amountIn],
  });

  let simulated = false;
  let exitExecutable = false;
  let expectedOut = 0n;
  let minOut = 0n;

  if (!params.skipSimulation && params.amountRaw > 0n) {
    try {
      const wethBalData = encodeFunctionData({
        abi: ERC20_WATCH_ABI,
        functionName: "balanceOf",
        args: [params.wallet],
      });
      const sim = await ethSimulateV1(params.chain, {
        blockStateCalls: [
          {
            calls: [
              { from: params.wallet, to: cfg.weth, data: wethBalData, value: "0x0" },
              { from: params.wallet, to: params.tokenAddress, data: approveData, value: "0x0" },
              { from: params.wallet, to: probeSwap.router, data: probeSwap.data, value: "0x0" },
              { from: params.wallet, to: cfg.weth, data: wethBalData, value: "0x0" },
            ],
          },
        ],
        traceTransfers: false,
        validation: false,
      });
      const calls = sim.blocks[0]?.calls ?? [];
      simulated = true;
      if (calls[1]?.status === "0x1" && calls[2]?.status === "0x1") {
        const preWeth = calls[0]?.returnData && calls[0].returnData.length >= 66 ? BigInt(calls[0].returnData.slice(0, 66)) : 0n;
        const postWeth = calls[3]?.returnData && calls[3].returnData.length >= 66 ? BigInt(calls[3].returnData.slice(0, 66)) : 0n;
        expectedOut = postWeth > preWeth ? postWeth - preWeth : 0n;
        if (expectedOut > 0n) {
          minOut = (expectedOut * BigInt(10_000 - EMERGENCY_SLIPPAGE_BPS)) / 10_000n;
          exitExecutable = true;
        }
      }
    } catch {
      simulated = false;
    }
  }

  // Re-encode final swap with slippage-bounded minOut (never blind 0 when simulated quote succeeded!)
  const finalSwap = encodeSwap(minOut, v3Fee);
  const transactions: ReadyToSignTx[] = [
    {
      to: params.tokenAddress,
      data: approveData,
      value: "0",
      description: `Approve ${amountIn.toString()} raw units of ${params.tokenAddress} to ${finalSwap.routeLabel} (${finalSwap.router})`,
    },
    {
      to: finalSwap.router,
      data: finalSwap.data,
      value: "0",
      description: `Emergency exit swap ${amountIn.toString()} raw units of ${params.tokenAddress} -> WETH via ${finalSwap.routeLabel} (minOut=${minOut.toString()})`,
    },
  ];

  return {
    action: "EMERGENCY_EXIT_SWAP",
    chain: params.chain,
    wallet: params.wallet,
    simulated,
    exitExecutable: params.skipSimulation ? true : exitExecutable,
    expectedOutRaw: expectedOut > 0n ? expectedOut.toString() : undefined,
    minOutRaw: minOut > 0n ? minOut.toString() : undefined,
    slippageBps: minOut > 0n ? EMERGENCY_SLIPPAGE_BPS : undefined,
    deadlineUnix: deadlineSec,
    transactions,
    note: simulated
      ? exitExecutable
        ? `Live exit simulation succeeded (expectedOut=${expectedOut.toString()} WETH wei; bounded minOut=${minOut.toString()} with ${EMERGENCY_SLIPPAGE_BPS / 100}% emergency slippage floor). Route through /v1/tx/bind before broadcasting.`
        : "WARNING: Live exit simulation reverted or yielded 0 WETH output. Do NOT sign blindly; verify pool route and re-simulate via /v1/tx/bind."
      : "Unverified exit template (wallet balance was 0 or simulation skipped). ALWAYS simulate via /v1/tx/bind before signing.",
  };
}

interface LeaseRow {
  id: string;
  poll_token: string;
  kind: "token" | "approval";
  chain: EvmChain;
  wallet: string;
  token_address: string;
  spender: string | null;
  holder_balance_hint: string | null;
  webhook_url: string | null;
  webhook_secret: string | null;
  status: "ACTIVE" | "ALERTED" | "EXPIRED" | "CANCELLED";
  check_interval_sec: number;
  created_at: number;
  expires_at: number;
  last_checked_at: number | null;
  baseline_json: string;
  latest_json: string | null;
}

interface AlertRow {
  id: string;
  lease_id: string;
  created_at: number;
  severity: "HIGH" | "CRITICAL";
  code: string;
  message: string;
  evidence_json: string;
  emergency_tx_json: string;
  webhook_delivered: number;
}

export class WatchLeaseManager {
  private readonly db: Database;
  private readonly allowLocalWebhooks: boolean;
  private readonly snapshotProvider: SnapshotProvider;
  private readonly minManualCheckIntervalMs: number;
  private readonly skipEmergencySimulation: boolean;
  private timer: ReturnType<typeof setInterval> | null = null;

  constructor(opts: WatchLeaseManagerOptions = {}) {
    const dbPath = opts.dbPath ?? APP_CONFIG.watchDbPath;
    if (dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new Database(dbPath);
    this.allowLocalWebhooks = opts.allowLocalWebhooks ?? false;
    this.snapshotProvider = opts.snapshotProvider ?? defaultSnapshotProvider;
    this.minManualCheckIntervalMs = opts.minManualCheckIntervalMs ?? 15_000;
    this.skipEmergencySimulation = opts.skipEmergencySimulation ?? false;
    this.initSchema();
  }

  private initSchema() {
    this.db.run(`
      CREATE TABLE IF NOT EXISTS watch_leases (
        id TEXT PRIMARY KEY,
        poll_token TEXT NOT NULL,
        kind TEXT NOT NULL,
        chain TEXT NOT NULL,
        wallet TEXT NOT NULL,
        token_address TEXT NOT NULL,
        spender TEXT,
        holder_balance_hint TEXT,
        webhook_url TEXT,
        webhook_secret TEXT,
        status TEXT NOT NULL,
        check_interval_sec INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        last_checked_at INTEGER,
        baseline_json TEXT NOT NULL,
        latest_json TEXT
      );
      CREATE TABLE IF NOT EXISTS watch_alerts (
        id TEXT PRIMARY KEY,
        lease_id TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        severity TEXT NOT NULL,
        code TEXT NOT NULL,
        message TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        emergency_tx_json TEXT NOT NULL,
        webhook_delivered INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (lease_id) REFERENCES watch_leases(id)
      );
      CREATE INDEX IF NOT EXISTS idx_watch_leases_status ON watch_leases(status, expires_at);
      CREATE INDEX IF NOT EXISTS idx_watch_alerts_lease ON watch_alerts(lease_id, created_at);
    `);
    // Safe migration for existing SQLite files created before webhook_secret was added
    try {
      this.db.run("ALTER TABLE watch_leases ADD COLUMN webhook_secret TEXT");
    } catch {
      // Column already exists
    }
  }

  public close() {
    this.stopPoller();
    this.db.close();
  }

  public startPoller(intervalMs = APP_CONFIG.watchPollIntervalMs) {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.pollDueLeases().catch((err) => {
        console.error("[watch-leases] background poll error:", err instanceof Error ? err.message : String(err));
      });
    }, Math.max(5_000, intervalMs));
  }

  public stopPoller() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  public async createLease(
    req: WatchLeaseCreateRequest,
    publicBaseUrl = APP_CONFIG.publicBaseUrl
  ): Promise<WatchLeaseCreateResponse> {
    const validatedWebhook = req.webhookUrl
      ? validateWebhookUrl(req.webhookUrl, this.allowLocalWebhooks)
      : null;
    const webhookSecret = validatedWebhook ? `whsec_${randomBytes(24).toString("hex")}` : null;

    const wallet = getAddress(req.wallet);
    const tokenAddress = getAddress(req.tokenAddress);
    const spender = req.kind === "approval" ? getAddress(req.spender) : undefined;
    const holderBalanceHint = req.kind === "token" ? (req.holderBalanceHint ?? null) : null;

    const baseline = await this.snapshotProvider({
      kind: req.kind,
      chain: req.chain,
      wallet,
      tokenAddress,
      spender,
    });

    const id = `wl_${randomBytes(10).toString("hex")}`;
    const pollToken = `wt_${randomBytes(24).toString("hex")}`;
    const now = Date.now();
    const expiresAt = now + req.durationHours * 3600 * 1000;

    this.db
      .query(
        `INSERT INTO watch_leases (
          id, poll_token, kind, chain, wallet, token_address, spender,
          holder_balance_hint, webhook_url, webhook_secret, status, check_interval_sec,
          created_at, expires_at, last_checked_at, baseline_json, latest_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        pollToken,
        req.kind,
        req.chain,
        wallet,
        tokenAddress,
        spender ?? null,
        holderBalanceHint,
        validatedWebhook,
        webhookSecret,
        req.checkIntervalSec,
        now,
        expiresAt,
        now,
        JSON.stringify(baseline),
        JSON.stringify(baseline)
      );

    const lease = this.getLease(id, pollToken)!;
    const base = publicBaseUrl.replace(/\/+$/, "");
    return {
      lease,
      pollToken,
      ...(webhookSecret ? { webhookSecret } : {}),
      pollUrl: `${base}/v1/watch/lease/${id}`,
      checkUrl: `${base}/v1/watch/lease/${id}/check`,
    };
  }

  public authenticateLease(leaseId: string, pollToken: string): LeaseRow | null {
    const row = this.db.query<LeaseRow, [string]>("SELECT * FROM watch_leases WHERE id = ?").get(leaseId);
    if (!row) return null;
    const expected = Buffer.from(row.poll_token, "utf8");
    const provided = Buffer.from(pollToken, "utf8");
    if (expected.length !== provided.length || !timingSafeEqual(expected, provided)) return null;
    return row;
  }

  public getLease(leaseId: string, pollToken: string): WatchLeaseRecord | null {
    const row = this.authenticateLease(leaseId, pollToken);
    if (!row) return null;

    if (row.status === "ACTIVE" && Date.now() > row.expires_at) {
      this.db.query("UPDATE watch_leases SET status = 'EXPIRED' WHERE id = ?").run(row.id);
      row.status = "EXPIRED";
    }

    const alerts = this.db
      .query<AlertRow, [string]>("SELECT * FROM watch_alerts WHERE lease_id = ? ORDER BY created_at DESC")
      .all(row.id)
      .map(
        (a): WatchAlert => ({
          id: a.id,
          leaseId: a.lease_id,
          createdAt: new Date(a.created_at).toISOString(),
          severity: a.severity,
          code: a.code,
          message: a.message,
          evidence: JSON.parse(a.evidence_json) as Record<string, unknown>,
          emergencyTx: JSON.parse(a.emergency_tx_json) as EmergencyAction,
          webhookDelivered: a.webhook_delivered === 1,
        })
      );

    return {
      id: row.id,
      kind: row.kind,
      chain: row.chain,
      wallet: row.wallet,
      tokenAddress: row.token_address,
      spender: row.spender ?? undefined,
      status: row.status,
      checkIntervalSec: row.check_interval_sec,
      createdAt: new Date(row.created_at).toISOString(),
      expiresAt: new Date(row.expires_at).toISOString(),
      lastCheckedAt: row.last_checked_at ? new Date(row.last_checked_at).toISOString() : null,
      baseline: JSON.parse(row.baseline_json) as Record<string, unknown>,
      latest: row.latest_json ? (JSON.parse(row.latest_json) as Record<string, unknown>) : null,
      alerts,
    };
  }

  public async checkLeaseNow(
    leaseId: string,
    pollToken: string,
    opts?: { bypassCooldown?: boolean }
  ): Promise<{ lease: WatchLeaseRecord; newAlerts: WatchAlert[]; cooldownActive?: boolean } | null> {
    const row = this.authenticateLease(leaseId, pollToken);
    if (!row) return null;

    const now = Date.now();
    if (now > row.expires_at) {
      this.db.query("UPDATE watch_leases SET status = 'EXPIRED' WHERE id = ?").run(row.id);
      return { lease: this.getLease(leaseId, pollToken)!, newAlerts: [] };
    }

    if (
      !opts?.bypassCooldown &&
      row.last_checked_at &&
      now - row.last_checked_at < this.minManualCheckIntervalMs
    ) {
      return { lease: this.getLease(leaseId, pollToken)!, newAlerts: [], cooldownActive: true };
    }

    const newAlerts = await this.evaluateLeaseRow(row);
    return { lease: this.getLease(leaseId, pollToken)!, newAlerts };
  }

  public async pollDueLeases(): Promise<number> {
    const now = Date.now();
    this.db.query("UPDATE watch_leases SET status = 'EXPIRED' WHERE status = 'ACTIVE' AND expires_at < ?").run(now);

    const rows = this.db
      .query<LeaseRow, [number, number]>(
        `SELECT * FROM watch_leases
         WHERE status IN ('ACTIVE', 'ALERTED')
           AND expires_at >= ?
           AND (last_checked_at IS NULL OR (? - last_checked_at) >= check_interval_sec * 1000)
         ORDER BY COALESCE(last_checked_at, 0) ASC, created_at ASC
         LIMIT 50`
      )
      .all(now, now);

    // Bounded concurrent evaluation (chunks of 5) instead of sequential awaits
    const chunkSize = 5;
    for (let i = 0; i < rows.length; i += chunkSize) {
      const chunk = rows.slice(i, i + chunkSize);
      await Promise.allSettled(
        chunk.map((row) =>
          this.evaluateLeaseRow(row).catch((err) => {
            console.error(
              `[watch-leases] failed checking ${row.id}:`,
              err instanceof Error ? err.message : String(err)
            );
          })
        )
      );
    }
    return rows.length;
  }

  private async evaluateLeaseRow(row: LeaseRow): Promise<WatchAlert[]> {
    const wallet = getAddress(row.wallet);
    const tokenAddress = getAddress(row.token_address);
    const spender = row.spender ? getAddress(row.spender) : undefined;
    const baseline = JSON.parse(row.baseline_json) as WatchSnapshot;

    const pinnedPool =
      baseline.kind === "token" && baseline.watchedPool
        ? { pairAddress: baseline.watchedPool.pairAddress, quoteTokenAddress: baseline.watchedPool.quoteTokenAddress }
        : null;
    const current = await this.snapshotProvider({
      kind: row.kind,
      chain: row.chain,
      wallet,
      tokenAddress,
      spender,
      pinnedPool,
    });

    const now = Date.now();
    this.db
      .query("UPDATE watch_leases SET last_checked_at = ?, latest_json = ? WHERE id = ?")
      .run(now, JSON.stringify(current), row.id);

    const existingCodes = new Set(
      this.db
        .query<{ code: string }, [string]>("SELECT code FROM watch_alerts WHERE lease_id = ?")
        .all(row.id)
        .map((r) => r.code)
    );

    const triggered: Array<{
      code: string;
      severity: "HIGH" | "CRITICAL";
      message: string;
      evidence: Record<string, unknown>;
      emergencyTx: EmergencyAction;
    }> = [];

    if (baseline.kind === "approval" && current.kind === "approval" && spender) {
      const allowance = BigInt(current.allowanceRaw);
      const pending: Array<{ code: string; severity: "HIGH" | "CRITICAL"; message: string; evidence: Record<string, unknown> }> = [];

      if (allowance > 0n) {
        const baselineThreats = new Set(baseline.spenderThreatCodes);
        const newThreats = current.spenderThreatCodes.filter((c) => !baselineThreats.has(c));
        if (newThreats.length > 0 && !existingCodes.has("WATCH_SPENDER_COMPROMISED")) {
          pending.push({
            code: "WATCH_SPENDER_COMPROMISED",
            severity: "CRITICAL",
            message: `Approved spender ${spender} triggered new threat-intel flags (${newThreats.join(", ")}) while allowance=${current.allowanceRaw} remains active!`,
            evidence: { spender, newThreats, allowanceRaw: current.allowanceRaw },
          });
        }

        if (
          baseline.spenderImplementation &&
          current.spenderImplementation &&
          baseline.spenderImplementation.toLowerCase() !== current.spenderImplementation.toLowerCase() &&
          !existingCodes.has("WATCH_SPENDER_PROXY_UPGRADED")
        ) {
          pending.push({
            code: "WATCH_SPENDER_PROXY_UPGRADED",
            severity: "CRITICAL",
            message: `Approved spender proxy ${spender} upgraded implementation from ${baseline.spenderImplementation} to ${current.spenderImplementation} while allowance remains active!`,
            evidence: {
              spender,
              previousImplementation: baseline.spenderImplementation,
              currentImplementation: current.spenderImplementation,
              allowanceRaw: current.allowanceRaw,
            },
          });
        } else if (
          baseline.spenderCodeHash !== current.spenderCodeHash &&
          !existingCodes.has("WATCH_SPENDER_CODE_CHANGED")
        ) {
          pending.push({
            code: "WATCH_SPENDER_CODE_CHANGED",
            severity: "CRITICAL",
            message: `Approved spender ${spender} bytecode hash changed on-chain while allowance remains active!`,
            evidence: {
              spender,
              previousCodeHash: baseline.spenderCodeHash,
              currentCodeHash: current.spenderCodeHash,
              allowanceRaw: current.allowanceRaw,
            },
          });
        }
      }

      if (pending.length > 0) {
        const emergencyTx = await buildEmergencyRevokeAction(
          row.chain,
          wallet,
          tokenAddress,
          spender,
          this.skipEmergencySimulation
        );
        for (const p of pending) triggered.push({ ...p, emergencyTx });
      }
    } else if (baseline.kind === "token" && current.kind === "token") {
      const pending: Array<{ code: string; severity: "HIGH" | "CRITICAL"; message: string; evidence: Record<string, unknown> }> = [];

      if (
        baseline.implementation &&
        current.implementation &&
        baseline.implementation.toLowerCase() !== current.implementation.toLowerCase() &&
        !existingCodes.has("WATCH_PROXY_UPGRADED")
      ) {
        pending.push({
          code: "WATCH_PROXY_UPGRADED",
          severity: "CRITICAL",
          message: `Token proxy ${tokenAddress} upgraded implementation from ${baseline.implementation} to ${current.implementation}!`,
          evidence: {
            previousImplementation: baseline.implementation,
            currentImplementation: current.implementation,
          },
        });
      }

      if (
        baseline.ownerOrAdmin &&
        current.ownerOrAdmin &&
        current.ownerOrAdmin.toLowerCase() !== ZERO_ADDRESS &&
        baseline.ownerOrAdmin.toLowerCase() !== current.ownerOrAdmin.toLowerCase() &&
        !existingCodes.has("WATCH_OWNER_CHANGED")
      ) {
        pending.push({
          code: "WATCH_OWNER_CHANGED",
          severity: "HIGH",
          message: `Token owner changed from ${baseline.ownerOrAdmin} to ${current.ownerOrAdmin}!`,
          evidence: {
            previousOwner: baseline.ownerOrAdmin,
            currentOwner: current.ownerOrAdmin,
          },
        });
      }

      if (baseline.canSell === true && current.canSell === false && !existingCodes.has("WATCH_SELL_BLOCKED")) {
        pending.push({
          code: "WATCH_SELL_BLOCKED",
          severity: "CRITICAL",
          message: `Token ${tokenAddress} was previously sellable and now FAILS live sell simulation (honeypot / trading pause activated)!`,
          evidence: { previousCanSell: baseline.canSell, currentCanSell: current.canSell },
        });
      }

      if (
        current.estimatedSellTaxBps !== null &&
        ((baseline.estimatedSellTaxBps !== null && current.estimatedSellTaxBps - baseline.estimatedSellTaxBps >= 500) ||
          (current.estimatedSellTaxBps >= 1500 && (baseline.estimatedSellTaxBps ?? 0) < 1500)) &&
        !existingCodes.has("WATCH_SELL_TAX_SPIKE")
      ) {
        pending.push({
          code: "WATCH_SELL_TAX_SPIKE",
          severity: "CRITICAL",
          message: `Token ${tokenAddress} sell tax spiked from ${(baseline.estimatedSellTaxBps ?? 0) / 100}% to ${current.estimatedSellTaxBps / 100}%!`,
          evidence: {
            previousSellTaxBps: baseline.estimatedSellTaxBps,
            currentSellTaxBps: current.estimatedSellTaxBps,
          },
        });
      }

      const basePool = baseline.watchedPool ?? null;
      const curPool = current.watchedPool ?? null;
      const samePinnedPool =
        basePool !== null && curPool !== null && basePool.pairAddress.toLowerCase() === curPool.pairAddress.toLowerCase();

      if (samePinnedPool && BigInt(basePool!.quoteReserveRaw) > 0n) {
        // Authoritative path: the quote-token reserve of the pinned pool, read on-chain
        const baseReserve = BigInt(basePool!.quoteReserveRaw);
        const curReserve = BigInt(curPool!.quoteReserveRaw);
        if (curReserve * 100n <= baseReserve * 70n && !existingCodes.has("WATCH_LIQUIDITY_PULL")) {
          const dropPct = Number(((baseReserve - curReserve) * 100n) / baseReserve);
          pending.push({
            code: "WATCH_LIQUIDITY_PULL",
            severity: "CRITICAL",
            message: `Token ${tokenAddress} pool ${basePool!.pairAddress} lost ${dropPct}% of its quote-token reserve since the lease started!`,
            evidence: {
              source: "onchain_pool_reserve",
              pool: basePool!.pairAddress,
              quoteToken: basePool!.quoteTokenAddress,
              previousQuoteReserveRaw: basePool!.quoteReserveRaw,
              currentQuoteReserveRaw: curPool!.quoteReserveRaw,
              dropPct,
            },
          });
        }
      } else if (
        // Fallback (no on-chain reserve available): indexer USD figure, and ONLY when it describes the same pool.
        // Comparing two different pools would turn a change of "best pool" into a false critical alert.
        baseline.pairAddress !== null &&
        current.pairAddress !== null &&
        baseline.pairAddress.toLowerCase() === current.pairAddress.toLowerCase() &&
        baseline.liquidityUsd !== null &&
        baseline.liquidityUsd >= 1_000 &&
        current.liquidityUsd !== null &&
        current.liquidityUsd <= baseline.liquidityUsd * 0.7 &&
        !existingCodes.has("WATCH_LIQUIDITY_PULL")
      ) {
        const dropPct = Math.round(((baseline.liquidityUsd - current.liquidityUsd) / baseline.liquidityUsd) * 100);
        pending.push({
          code: "WATCH_LIQUIDITY_PULL",
          severity: "CRITICAL",
          message: `Token ${tokenAddress} DEX liquidity dropped ${dropPct}% ($${Math.round(baseline.liquidityUsd)} -> $${Math.round(current.liquidityUsd)})!`,
          evidence: {
            previousLiquidityUsd: baseline.liquidityUsd,
            currentLiquidityUsd: current.liquidityUsd,
            dropPct,
          },
        });
      }

      if (
        baseline.verdict !== "BLOCK" &&
        current.verdict === "BLOCK" &&
        pending.length === 0 &&
        !existingCodes.has("WATCH_VERDICT_BLOCKED")
      ) {
        pending.push({
          code: "WATCH_VERDICT_BLOCKED",
          severity: "CRITICAL",
          message: `Token ${tokenAddress} security verdict degraded from ${baseline.verdict} to BLOCK!`,
          evidence: { previousVerdict: baseline.verdict, currentVerdict: current.verdict },
        });
      }

      if (pending.length > 0) {
        const bal = BigInt(current.holderBalanceRaw);
        const hint = row.holder_balance_hint ? BigInt(row.holder_balance_hint) : 0n;
        const exitAmount = bal > 0n ? bal : hint;
        const emergencyTx = await buildEmergencyExitAction({
          chain: row.chain,
          wallet,
          tokenAddress,
          amountRaw: exitAmount,
          dex: current.dex ?? baseline.dex,
          pairAddress: current.pairAddress ?? baseline.pairAddress,
          canSell: current.canSell,
          skipSimulation: this.skipEmergencySimulation,
        });
        for (const p of pending) triggered.push({ ...p, emergencyTx });
      }
    }

    const createdAlerts: WatchAlert[] = [];
    for (const t of triggered) {
      const alertId = `wa_${randomBytes(8).toString("hex")}`;
      let webhookDelivered = false;

      const alertObj: WatchAlert = {
        id: alertId,
        leaseId: row.id,
        createdAt: new Date(now).toISOString(),
        severity: t.severity,
        code: t.code,
        message: t.message,
        evidence: t.evidence,
        emergencyTx: t.emergencyTx,
        webhookDelivered: false,
      };

      if (row.webhook_url) {
        try {
          const tsSec = Math.floor(now / 1000);
          const rawBody = JSON.stringify({ event: "watch.alert", alert: alertObj });
          const headers: Record<string, string> = {
            "Content-Type": "application/json",
            "User-Agent": "tx-firewall-watch/2.0",
            "X-TxFirewall-Event": "watch.alert",
            "X-TxFirewall-Timestamp": String(tsSec),
          };
          if (row.webhook_secret) {
            headers["X-TxFirewall-Signature"] = signWebhookPayload(row.webhook_secret, tsSec, rawBody);
          }
          const res = await fetch(row.webhook_url, {
            method: "POST",
            headers,
            body: rawBody,
            // Never follow redirects: a validated public HTTPS URL could otherwise bounce the request to an
            // internal address (blind SSRF). A 3xx answer simply counts as "not delivered".
            redirect: "manual",
            signal: AbortSignal.timeout(4000),
          });
          webhookDelivered = res.ok;
          alertObj.webhookDelivered = webhookDelivered;
        } catch {
          webhookDelivered = false;
        }
      }

      this.db
        .query(
          `INSERT INTO watch_alerts (
            id, lease_id, created_at, severity, code, message, evidence_json, emergency_tx_json, webhook_delivered
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          alertId,
          row.id,
          now,
          t.severity,
          t.code,
          t.message,
          JSON.stringify(t.evidence),
          JSON.stringify(t.emergencyTx),
          webhookDelivered ? 1 : 0
        );

      createdAlerts.push(alertObj);
    }

    if (createdAlerts.length > 0) {
      this.db.query("UPDATE watch_leases SET status = 'ALERTED' WHERE id = ?").run(row.id);
    }

    return createdAlerts;
  }
}

let defaultWatchManager: WatchLeaseManager | null = null;

export function getDefaultWatchLeaseManager(): WatchLeaseManager {
  if (!defaultWatchManager) {
    defaultWatchManager = new WatchLeaseManager();
  }
  return defaultWatchManager;
}
