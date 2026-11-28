import { generateKeyPairSync } from "node:crypto";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { buildFacilitatorClients } from "../src/x402.ts";
import { describe, expect, setSystemTime, test } from "bun:test";
import { createApp } from "../src/app.ts";
import { parseEip7702Delegate } from "../src/engines/evm/rpc.ts";
import { detectSolanaStateChanges, type ParsedAccountEntry } from "../src/engines/solana/preflight.ts";
import { walkTonTrace, type TonTraceNode, type WalkStats } from "../src/engines/ton/preflight.ts";
import { resolveForwardedClientIp } from "../src/middleware/rateLimit.ts";
import {
  filterAcceptablePayments,
  isSafePaymentEndpoint,
  parseUsdcToAtomic,
  resolveMaxPaymentAtomic,
} from "../src/mcp/paymentPolicy.ts";
import { billingWaiver, withBillingNote } from "../src/services/billing.ts";
import { OFAC_SDN_EVM_ADDRESSES, OFAC_SDN_SOLANA_ADDRESSES } from "../src/services/ofacSdn.generated.ts";
import {
  clearGoPlusTokenCache,
  computeGoPlusSign,
  getGoPlusAccessToken,
  lookupLocalThreat,
} from "../src/services/threatIntel.ts";
import { WatchLeaseManager, type TokenWatchSnapshot } from "../src/services/watchLeases.ts";

const BASE = "eip155:8453";
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

describe("Billing waiver — callers are not charged for non-answers", () => {
  const cov = (skipped: Array<{ check: string; reason: string; structural?: boolean }>) => ({
    complete: false,
    checksExecuted: ["x"],
    checksSkipped: skipped,
  });

  test("structural coverage gap -> HTTP 501, not charged", () => {
    const w = billingWaiver({
      verdict: "UNKNOWN",
      coverage: cov([{ check: "live_solana_address_reputation_feed", reason: "No live feed configured", structural: true }]),
    });
    expect(w?.status).toBe(501);
    expect(w?.code).toBe("STRUCTURAL_COVERAGE_GAP");
  });

  test("upstream degradation -> HTTP 503, not charged (takes precedence over a structural gap)", () => {
    const w = billingWaiver({
      verdict: "UNKNOWN",
      coverage: cov([
        { check: "goplus_token_security", reason: "GoPlus token_security empty (code=4029)" },
        { check: "ton_custom_jetton_wallet_tvm_exec", reason: "cannot execute", structural: true },
      ]),
    });
    expect(w?.status).toBe(503);
    expect(w?.code).toBe("UPSTREAM_DEGRADED");
  });

  test("answers that carry a real verdict, and ordinary UNKNOWNs, are charged normally", () => {
    const structural = cov([{ check: "c", reason: "r", structural: true }]);
    expect(billingWaiver({ verdict: "SAFE", coverage: { complete: true, checksExecuted: [], checksSkipped: [] } })).toBeNull();
    // A structural gap does not waive the charge when real risk was found (WARN / BLOCK are answers)
    expect(billingWaiver({ verdict: "WARN", coverage: structural })).toBeNull();
    expect(billingWaiver({ verdict: "BLOCK", coverage: structural })).toBeNull();
    // UNKNOWN because no DEX route exists: work was done and partial data returned -> charged
    expect(
      billingWaiver({ verdict: "UNKNOWN", coverage: cov([{ check: "evm_multiblock_roundtrip_sim", reason: "No supported liquid DEX route" }]) })
    ).toBeNull();
  });

  test("waived reports carry an explicit billing note", () => {
    const report = { verdict: "UNKNOWN", coverage: cov([{ check: "c", reason: "r", structural: true }]) };
    const noted = withBillingNote(report, billingWaiver(report)) as any;
    expect(noted.billing.charged).toBe(false);
    expect(noted.billing.code).toBe("STRUCTURAL_COVERAGE_GAP");
    expect(withBillingNote(report, null)).toBe(report);
  });
});

describe("Rate limiter — client IP resolution behind reverse proxies", () => {
  const hdr = (h: Record<string, string>) => (name: string) => h[name.toLowerCase()];

  test("reads X-Forwarded-For from the RIGHT by trusted hop count (client-supplied left entries are ignored)", () => {
    // One trusted proxy appended the real client address; the left entry was sent by the client
    expect(resolveForwardedClientIp(hdr({ "x-forwarded-for": "6.6.6.6, 203.0.113.9" }), 1)).toBe("203.0.113.9");
    // Two trusted hops (CDN -> load balancer -> app)
    expect(resolveForwardedClientIp(hdr({ "x-forwarded-for": "6.6.6.6, 203.0.113.9, 10.0.0.2" }), 2)).toBe("203.0.113.9");
    // Not enough hops present -> cannot be trusted
    expect(resolveForwardedClientIp(hdr({ "x-forwarded-for": "203.0.113.9" }), 2)).toBeNull();
    expect(resolveForwardedClientIp(hdr({}), 1)).toBeNull();
  });

  test("an explicit edge header takes precedence when configured", () => {
    expect(
      resolveForwardedClientIp(hdr({ "cf-connecting-ip": "198.51.100.4", "x-forwarded-for": "6.6.6.6" }), 1, "cf-connecting-ip")
    ).toBe("198.51.100.4");
  });

  test("TRUST_PROXY=true: rotating a spoofed left-most X-Forwarded-For entry does NOT bypass the limit", async () => {
    const app = createApp({
      x402: { enabled: false },
      rateLimitFreeRpm: 2,
      rateLimitPaidRpm: 2,
      trustProxy: true,
      trustedProxyHops: 1,
      watchManager: new WatchLeaseManager({ dbPath: ":memory:" }),
    });
    const statuses: number[] = [];
    for (let i = 0; i < 5; i++) {
      // Client rotates the entry it controls; the trusted proxy always appends the same real address
      const res = await app.request("/", { headers: { "x-forwarded-for": `198.51.100.${10 + i}, 203.0.113.77` } });
      statuses.push(res.status);
    }
    expect(statuses).toEqual([200, 200, 429, 429, 429]);

    // A genuinely different client (different right-most entry) gets its own bucket
    const other = await app.request("/", { headers: { "x-forwarded-for": "198.51.100.10, 203.0.113.78" } });
    expect(other.status).toBe(200);
  });

  test("TRUST_PROXY=false: proxy headers are ignored entirely", async () => {
    const app = createApp({
      x402: { enabled: false },
      rateLimitFreeRpm: 2,
      rateLimitPaidRpm: 2,
      trustProxy: false,
      watchManager: new WatchLeaseManager({ dbPath: ":memory:" }),
    });
    const statuses: number[] = [];
    for (let i = 0; i < 4; i++) {
      statuses.push((await app.request("/", { headers: { "x-forwarded-for": `198.51.100.${i}` } })).status);
    }
    expect(statuses).toEqual([200, 200, 429, 429]);
  });
});

describe("MCP auto-pay — the wallet never signs an arbitrary challenge", () => {
  const max = resolveMaxPaymentAtomic("0.05");

  test("parses USDC ceilings and rejects malformed values", () => {
    expect(parseUsdcToAtomic("0.05")).toBe(50_000n);
    expect(parseUsdcToAtomic("$1")).toBe(1_000_000n);
    expect(parseUsdcToAtomic("1.2345678")).toBeNull();
    expect(parseUsdcToAtomic("abc")).toBeNull();
    expect(resolveMaxPaymentAtomic(undefined)).toBe(50_000n);
    expect(() => resolveMaxPaymentAtomic("lots")).toThrow(/TX_FIREWALL_MAX_PAYMENT_USDC/);
  });

  test("accepts a normal Base USDC price under the ceiling", () => {
    const { acceptable, refusal } = filterAcceptablePayments(
      [{ scheme: "exact", network: BASE, asset: BASE_USDC, amount: "15000", payTo: "0x1111111111111111111111111111111111111111" }],
      max
    );
    expect(refusal).toBeUndefined();
    expect(acceptable).toHaveLength(1);
  });

  test("refuses an inflated price, a different asset, a different network, and a non-exact scheme", () => {
    const inflated = filterAcceptablePayments([{ scheme: "exact", network: BASE, asset: BASE_USDC, amount: "5000000000" }], max);
    expect(inflated.acceptable).toHaveLength(0);
    expect(inflated.refusal).toMatch(/exceeds the 0\.05 USDC ceiling/);

    const wrongAsset = filterAcceptablePayments(
      [{ scheme: "exact", network: BASE, asset: "0x4200000000000000000000000000000000000006", amount: "100" }],
      max
    );
    expect(wrongAsset.refusal).toMatch(/not Base USDC/);

    const wrongNet = filterAcceptablePayments([{ scheme: "exact", network: "eip155:1", asset: BASE_USDC, amount: "100" }], max);
    expect(wrongNet.refusal).toMatch(/not Base/);

    const upto = filterAcceptablePayments([{ scheme: "upto", network: BASE, asset: BASE_USDC, amount: "100" }], max);
    expect(upto.refusal).toMatch(/scheme upto not supported/);

    expect(filterAcceptablePayments(undefined, max).refusal).toMatch(/server offered none/);
  });

  test("keeps only the acceptable option when a server offers a mix", () => {
    const { acceptable } = filterAcceptablePayments(
      [
        { scheme: "exact", network: BASE, asset: BASE_USDC, amount: "999999999" },
        { scheme: "exact", network: BASE, asset: BASE_USDC, amount: "20000" },
      ],
      max
    );
    expect(acceptable.map((a) => a.amount)).toEqual(["20000"]);
  });

  test("wallet key is only used over HTTPS (localhost allowed for development)", () => {
    expect(isSafePaymentEndpoint("https://api.example.com")).toBe(true);
    expect(isSafePaymentEndpoint("http://localhost:4020")).toBe(true);
    expect(isSafePaymentEndpoint("http://127.0.0.1:4020")).toBe(true);
    expect(isSafePaymentEndpoint("http://api.example.com")).toBe(false);
    expect(isSafePaymentEndpoint("not a url")).toBe(false);
  });
});

describe("Watch-lease webhooks — redirects are never followed", () => {
  test("a webhook that answers 302 to an internal address is not followed and counts as undelivered", async () => {
    let internalHits = 0;
    const internal = Bun.serve({
      port: 0,
      fetch() {
        internalHits++;
        return new Response("internal secret");
      },
    });
    let hookHits = 0;
    const redirector = Bun.serve({
      port: 0,
      fetch() {
        hookHits++;
        return new Response(null, { status: 302, headers: { Location: `http://127.0.0.1:${internal.port}/latest/meta-data/` } });
      },
    });

    let phase: "baseline" | "compromised" = "baseline";
    const manager = new WatchLeaseManager({
      dbPath: ":memory:",
      allowLocalWebhooks: true,
      skipEmergencySimulation: true,
      snapshotProvider: async () => ({
        kind: "approval",
        checkedAt: new Date().toISOString(),
        allowanceRaw: "1000000000",
        spenderCodeHash: "0x" + "11".repeat(32),
        spenderIsProxy: false,
        spenderImplementation: null,
        spenderThreatCodes: phase === "baseline" ? [] : ["GOPLUS_PHISHING_ACTIVITY"],
      }),
    });

    try {
      const created = await manager.createLease({
        kind: "approval",
        chain: "base",
        wallet: "0x1111111111111111111111111111111111111111",
        tokenAddress: BASE_USDC,
        spender: "0x2222222222222222222222222222222222222222",
        durationHours: 24,
        checkIntervalSec: 300,
        webhookUrl: `http://127.0.0.1:${redirector.port}/hook`,
      });
      phase = "compromised";
      const res = await manager.checkLeaseNow(created.lease.id, created.pollToken, { bypassCooldown: true });

      expect(res!.newAlerts.length).toBeGreaterThan(0);
      expect(hookHits).toBe(res!.newAlerts.length); // the webhook itself was called once per alert
      expect(internalHits).toBe(0); // ...but the redirect target was never contacted
      expect(res!.newAlerts.every((a) => a.webhookDelivered === false)).toBe(true);
    } finally {
      manager.close();
      redirector.stop(true);
      internal.stop(true);
    }
  });
});

describe("EIP-7702 delegation designator", () => {
  test("recognises a delegated EOA and extracts the delegate; ignores ordinary code", () => {
    // Real mainnet example: Anvil's dev address #0 on Base is delegated to this third-party contract
    expect(parseEip7702Delegate("0xef01008a67b5020ee254ef48e3b6a04927f39baf7e408a")).toBe(
      "0x8a67b5020ee254ef48e3b6a04927f39baf7e408a"
    );
    expect(parseEip7702Delegate("0xEF01008A67B5020EE254EF48E3B6A04927F39BAF7E408A")).toBe(
      "0x8a67b5020ee254ef48e3b6a04927f39baf7e408a"
    );
    expect(parseEip7702Delegate("0x")).toBeNull();
    expect(parseEip7702Delegate(null)).toBeNull();
    expect(parseEip7702Delegate("0x6080604052348015600f57600080fd5b50")).toBeNull();
    // Right prefix, wrong length -> not a designator
    expect(parseEip7702Delegate("0xef01008a67b5020ee254ef48e3b6a04927f39baf7e40")).toBeNull();
  });
});

describe("Watch leases — poll token handling, pinned pool, fair polling", () => {
  const WALLET = "0x1111111111111111111111111111111111111111";
  const POOL_A = "0x00000000000000000000000000000000000000aa";
  const POOL_B = "0x00000000000000000000000000000000000000bb";
  const WETH = "0x4200000000000000000000000000000000000006";

  const tokenSnapshot = (over: Partial<TokenWatchSnapshot>): TokenWatchSnapshot => ({
    kind: "token",
    checkedAt: new Date().toISOString(),
    verdict: "SAFE",
    isProxy: false,
    implementation: null,
    ownerOrAdmin: null,
    canSell: true,
    estimatedSellTaxBps: 0,
    liquidityUsd: 100_000,
    dex: "uniswap",
    pairAddress: POOL_A,
    quoteToken: "WETH",
    holderBalanceRaw: "1000",
    watchedPool: { pairAddress: POOL_A, quoteTokenAddress: WETH, quoteReserveRaw: "1000000" },
    ...over,
  });

  const tokenLease = { kind: "token", chain: "base", wallet: WALLET, tokenAddress: BASE_USDC, durationHours: 24, checkIntervalSec: 300 } as const;

  test("poll token is accepted only in the Authorization header, never in the URL", async () => {
    const manager = new WatchLeaseManager({ dbPath: ":memory:", skipEmergencySimulation: true, snapshotProvider: async () => tokenSnapshot({}) });
    try {
      const app = createApp({ x402: { enabled: false }, disableRateLimit: true, watchManager: manager });
      const created = await manager.createLease(tokenLease);
      const url = `/v1/watch/lease/${created.lease.id}`;

      expect((await app.request(`${url}?pollToken=${created.pollToken}`)).status).toBe(401);
      expect((await app.request(url, { headers: { Authorization: `Bearer ${created.pollToken}` } })).status).toBe(200);
      // Wrong token of the same length and a shorter one are both rejected
      const wrong = created.pollToken.slice(0, -1) + (created.pollToken.endsWith("0") ? "1" : "0");
      expect((await app.request(url, { headers: { Authorization: `Bearer ${wrong}` } })).status).toBe(401);
      expect((await app.request(url, { headers: { Authorization: "Bearer wt_short" } })).status).toBe(401);
    } finally {
      manager.close();
    }
  });

  test("liquidity alert follows the PINNED pool's on-chain reserve, not whichever pool an indexer ranks best", async () => {
    let next: TokenWatchSnapshot = tokenSnapshot({});
    const pinnedSeen: Array<unknown> = [];
    const manager = new WatchLeaseManager({
      dbPath: ":memory:",
      skipEmergencySimulation: true,
      snapshotProvider: async (p) => {
        pinnedSeen.push(p.pinnedPool ?? null);
        return next;
      },
    });
    try {
      const created = await manager.createLease(tokenLease);
      expect(pinnedSeen[0]).toBeNull(); // the baseline pins today's pool

      // 1. The indexer now ranks a different, smaller pool "best" (USD figure drops 60%), but the pinned pool's
      //    on-chain reserve is unchanged -> this used to fire a false CRITICAL alert. It must not.
      next = tokenSnapshot({ pairAddress: POOL_B, liquidityUsd: 40_000 });
      let res = await manager.checkLeaseNow(created.lease.id, created.pollToken, { bypassCooldown: true });
      expect(res!.newAlerts.map((a) => a.code)).not.toContain("WATCH_LIQUIDITY_PULL");
      expect(pinnedSeen[1]).toEqual({ pairAddress: POOL_A, quoteTokenAddress: WETH }); // re-checks measure the pinned pool

      // 2. The pinned pool really loses 40% of its reserve while the indexer's USD figure looks healthy -> alert
      next = tokenSnapshot({ liquidityUsd: 100_000, watchedPool: { pairAddress: POOL_A, quoteTokenAddress: WETH, quoteReserveRaw: "600000" } });
      res = await manager.checkLeaseNow(created.lease.id, created.pollToken, { bypassCooldown: true });
      const pull = res!.newAlerts.find((a) => a.code === "WATCH_LIQUIDITY_PULL");
      expect(pull).toBeDefined();
      expect(pull!.evidence.source).toBe("onchain_pool_reserve");
      expect(pull!.evidence.dropPct).toBe(40);
    } finally {
      manager.close();
    }
  });

  test("without an on-chain reserve, the indexer figure is only compared for the SAME pool", async () => {
    let next: TokenWatchSnapshot = tokenSnapshot({ watchedPool: null });
    const manager = new WatchLeaseManager({ dbPath: ":memory:", skipEmergencySimulation: true, snapshotProvider: async () => next });
    try {
      const created = await manager.createLease(tokenLease);
      next = tokenSnapshot({ watchedPool: null, pairAddress: POOL_B, liquidityUsd: 10_000 });
      let res = await manager.checkLeaseNow(created.lease.id, created.pollToken, { bypassCooldown: true });
      expect(res!.newAlerts.map((a) => a.code)).not.toContain("WATCH_LIQUIDITY_PULL");

      next = tokenSnapshot({ watchedPool: null, pairAddress: POOL_A, liquidityUsd: 10_000 });
      res = await manager.checkLeaseNow(created.lease.id, created.pollToken, { bypassCooldown: true });
      expect(res!.newAlerts.map((a) => a.code)).toContain("WATCH_LIQUIDITY_PULL");
    } finally {
      manager.close();
    }
  });

  test("background poller checks the longest-waiting leases first", async () => {
    const order: string[] = [];
    const manager = new WatchLeaseManager({
      dbPath: ":memory:",
      skipEmergencySimulation: true,
      snapshotProvider: async (p) => {
        order.push(p.wallet.toLowerCase());
        return tokenSnapshot({});
      },
    });
    const t0 = Date.now();
    try {
      const wallets = ["0x00000000000000000000000000000000000000c1", "0x00000000000000000000000000000000000000a1", "0x00000000000000000000000000000000000000b1"];
      // Created in the order C, A, B (so insertion order differs from the fair order)
      const leases = [];
      for (const wallet of wallets) leases.push(await manager.createLease({ ...tokenLease, wallet }));

      // C is re-checked 100s later, so it has waited the least by the time everything is due again
      setSystemTime(new Date(t0 + 100_000));
      await manager.checkLeaseNow(leases[0]!.lease.id, leases[0]!.pollToken, { bypassCooldown: true });

      setSystemTime(new Date(t0 + 500_000));
      order.length = 0;
      expect(await manager.pollDueLeases()).toBe(3);
      expect(order).toEqual([wallets[1]!, wallets[2]!, wallets[0]!]); // A, B (oldest), then C
    } finally {
      setSystemTime();
      manager.close();
    }
  });
});

describe("MCP pricing — each tool costs the same as its REST endpoint", () => {
  test("the x402 challenge for tools/call carries the price of the tool being called", async () => {
    const facilitator: any = {
      getSupported: async () => ({
        kinds: [
          { x402Version: 2, scheme: "exact", network: "eip155:8453" },
          { x402Version: 2, scheme: "exact", network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" },
        ],
        extensions: ["bazaar"],
        signers: {},
      }),
      verify: async () => ({ isValid: false, invalidReason: "mock" }),
      settle: async () => ({ success: false, errorReason: "mock" }),
    };
    const manager = new WatchLeaseManager({ dbPath: ":memory:" });
    try {
      const app = createApp({
        x402: { enabled: true, basePayTo: "0x1111111111111111111111111111111111111111", facilitatorClient: facilitator, syncFacilitatorOnStart: true },
        disableRateLimit: true,
        watchManager: manager,
      });
      const challengeAmount = async (tool: string) => {
        const res = await app.request("/mcp", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: {} } }),
        });
        expect(res.status).toBe(402);
        const required = JSON.parse(Buffer.from(res.headers.get("PAYMENT-REQUIRED")!, "base64").toString("utf8"));
        return required.accepts[0].amount as string;
      };
      // USDC has 6 decimals: $0.005 = 5000, $0.01 = 10000, $0.015 = 15000, $0.02 = 20000
      expect(await challengeAmount("address_risk")).toBe("5000");
      expect(await challengeAmount("tx_preflight")).toBe("10000");
      expect(await challengeAmount("token_safety")).toBe("15000");
      expect(await challengeAmount("tx_bind")).toBe("15000");
      expect(await challengeAmount("watch_lease_create")).toBe("20000");
    } finally {
      manager.close();
    }
  });
});

describe("Solana preflight — ownership and delegation changes read from account state", () => {
  const SYSTEM = "11111111111111111111111111111111";
  const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
  const SIGNER = "Signer1111111111111111111111111111111111111";
  const ATA = "TokenAcct111111111111111111111111111111111111";
  const ATTACKER = "Attacker11111111111111111111111111111111111";
  const MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

  const wallet = (owner = SYSTEM): ParsedAccountEntry => ({ lamports: 1_000_000_000, owner });
  const tokenAccount = (authority: string, delegate?: string): ParsedAccountEntry => ({
    lamports: 2_039_280,
    owner: TOKEN_PROGRAM,
    data: {
      program: "spl-token",
      parsed: {
        type: "account",
        info: {
          mint: MINT,
          owner: authority,
          tokenAmount: { amount: "5000000", decimals: 6 },
          ...(delegate ? { delegate, delegatedAmount: { amount: "5000000" } } : {}),
        },
      },
    },
  });
  const run = (post: Array<ParsedAccountEntry | null>, alreadyFlagged: string[] = []) =>
    detectSolanaStateChanges({
      signer: SIGNER,
      addresses: [SIGNER, ATA],
      pre: [wallet(), tokenAccount(SIGNER)],
      post,
      alreadyFlagged: new Set(alreadyFlagged),
    }).map((f) => `${f.code}:${f.severity}`);

  test("nothing changed -> no flags", () => {
    expect(run([wallet(), tokenAccount(SIGNER)])).toEqual([]);
  });

  test("wallet reassigned to another program (Assign, even via CPI) -> CRITICAL", () => {
    expect(run([wallet(ATTACKER), tokenAccount(SIGNER)])).toEqual(["SOLANA_WALLET_OWNER_PROGRAM_CHANGED:CRITICAL"]);
  });

  test("token account authority moved away from the signer (SetAuthority via CPI) -> CRITICAL", () => {
    expect(run([wallet(), tokenAccount(ATTACKER)])).toEqual(["SOLANA_TOKEN_ACCOUNT_AUTHORITY_CHANGED:CRITICAL"]);
  });

  test("a new delegate appears on the signer's token account (Approve via CPI) -> HIGH", () => {
    expect(run([wallet(), tokenAccount(SIGNER, ATTACKER)])).toEqual(["SOLANA_TOKEN_DELEGATE_SET:HIGH"]);
  });

  test("does not double-report what the top-level instruction decode already flagged", () => {
    expect(run([wallet(ATTACKER), tokenAccount(ATTACKER)], ["SOLANA_ACCOUNT_ASSIGN_DETECTED", "SOLANA_SET_AUTHORITY_DETECTED"])).toEqual([]);
    expect(run([wallet(), tokenAccount(SIGNER, ATTACKER)], ["SPL_TOKEN_DELEGATE_APPROVAL"])).toEqual([]);
  });

  test("closed or newly created accounts are left to the balance diff", () => {
    expect(run([wallet(), null])).toEqual([]);
  });
});

describe("TON preflight — a first payment to a new wallet is not a failed transaction", () => {
  const WALLET = "0:cd1f0b2a5f4c667b525e819625d771d34ce6c7b7dc16f07ac932a9bd0153e29b";
  const NEW = "0:a68ef3ec201f79868b5bb04698f343c176c4ffccdcb6d7b86bcf4a6ed64e83fd";
  const root = (children: TonTraceNode[]): TonTraceNode => ({
    transaction: { account: { address: WALLET }, success: true, aborted: false, compute_phase: { success: true, exit_code: 0 }, action_phase: { success: true } },
    children,
  });
  const walk = (trace: TonTraceNode): WalkStats => {
    const stats: WalkStats = {
      totalNodes: 0,
      creditedUninitAccounts: [],
      totalComputeGas: 0n,
      totalFeesNano: 0n,
      rootFailed: false,
      childFailures: [],
      scamAccountsTouched: [],
      destroyedAccounts: [],
    };
    walkTonTrace(trace, 0, stats);
    return stats;
  };
  // Child transaction exactly as TonAPI's emulator reports it for a transfer to an address with no code
  const creditToNewAccount = (bounce: boolean): TonTraceNode => ({
    transaction: {
      account: { address: NEW },
      success: true,
      aborted: true,
      compute_phase: { skipped: true, skip_reason: "cskip_no_state" },
      in_msg: { bounce, bounced: false, value: 50_000_000 },
    },
  });

  test("non-bounceable transfer to an address with no contract yet: credited, not a failure", () => {
    const stats = walk(root([creditToNewAccount(false)]));
    expect(stats.rootFailed).toBe(false);
    expect(stats.childFailures).toHaveLength(0);
    expect(stats.creditedUninitAccounts).toEqual([NEW]);
  });

  test("the bounceable variant IS a failure (the funds bounce back, minus fees)", () => {
    const stats = walk(root([creditToNewAccount(true)]));
    expect(stats.childFailures).toHaveLength(1);
    expect(stats.creditedUninitAccounts).toHaveLength(0);
  });

  test("a child whose contract code fails is still a failure", () => {
    const stats = walk(
      root([
        {
          transaction: {
            account: { address: NEW },
            success: false,
            aborted: true,
            compute_phase: { skipped: false, success: false, exit_code: 35 },
            in_msg: { bounce: true, bounced: false },
          },
        },
      ])
    );
    expect(stats.childFailures).toHaveLength(1);
    expect(stats.childFailures[0]!.exitCode).toBe(35);
  });
});

describe("Threat registry — provenance is accurate and the full OFAC list is loaded", () => {
  test("the complete OFAC SDN address list is available offline", () => {
    expect(OFAC_SDN_EVM_ADDRESSES.size).toBeGreaterThan(100);
    // Every curated OFAC entry must really be on the official list
    for (const addr of [
      "0x098b716b8aaf21512996dc57eb0615e2383e2f96",
      "0xa0e1c89ef1a489c9c7de96311ed5ce5d32c20e4b",
      "0x3cffd56b47b7b41c56258d9c7731abadc360e073",
      "0x53b6936513e738f44fb50d2b9476730c0ab3bfc1",
      "0x6f1ca141a28907f78ebaa64fb83a9088b02a8352",
    ]) {
      expect(OFAC_SDN_EVM_ADDRESSES.has(addr)).toBe(true);
      expect(lookupLocalThreat("ethereum", addr)?.source).toBe("OFAC_SDN");
    }
  });

  test("a sanctioned address that is not in the curated registry is still caught, on any EVM chain and any casing", () => {
    const curated = new Set(["0x098b716b8aaf21512996dc57eb0615e2383e2f96", "0xa0e1c89ef1a489c9c7de96311ed5ce5d32c20e4b", "0x3cffd56b47b7b41c56258d9c7731abadc360e073", "0x53b6936513e738f44fb50d2b9476730c0ab3bfc1", "0x6f1ca141a28907f78ebaa64fb83a9088b02a8352"]);
    const other = [...OFAC_SDN_EVM_ADDRESSES].find((a) => !curated.has(a))!;
    for (const chain of ["ethereum", "base", "arbitrum", "optimism"]) {
      expect(lookupLocalThreat(chain, other.toUpperCase().replace("0X", "0x"))?.category).toBe("OFAC_SANCTIONED");
    }
    for (const sol of OFAC_SDN_SOLANA_ADDRESSES) {
      expect(lookupLocalThreat("solana", sol)?.category).toBe("OFAC_SANCTIONED");
    }
  });

  test("Tornado Cash is labelled as a mixer, not as currently sanctioned (it was delisted in March 2025)", () => {
    const router = "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b";
    expect(OFAC_SDN_EVM_ADDRESSES.has(router)).toBe(false);
    const rec = lookupLocalThreat("ethereum", router)!;
    expect(rec.category).toBe("MIXER");
    expect(rec.source).toBe("KNOWN_MIXER");
    expect(rec.label).toMatch(/removed from the OFAC SDN list/);
  });

  test("unverified drainer entries are gone; the corroborated one remains", () => {
    expect(lookupLocalThreat("ethereum", "0x0000db5c8b030ae20308ac975898e09741e70000")?.category).toBe("DRAINER");
    for (const removed of [
      "0x000087a4d5c627b665d1c0c5a5c7e7c8a56d0000",
      "0x63605e53d422c4f1ac0e01390ac5afaf84c4556b",
      "0x412f10aad97fd78da6736387fe2c84931ac20313",
      "0x00000000ae347930bd1e7b0f35588b92280f9e75",
    ]) {
      expect(lookupLocalThreat("ethereum", removed)).toBeNull();
    }
  });
});

describe("GoPlus auth — App Key + App Secret token exchange & caching", () => {
  test("computes exact SHA-1 sign matching GoPlus official specification", () => {
    expect(computeGoPlusSign("mBOMg20QW11BbtyH4Zh0", 1647847498, "V6aRfxlPJwN3ViJSIFSCdxPvneajuJsh")).toBe(
      "7293d385b9225b3c3f232b76ba97255d0e21063e"
    );
  });

  test("exchanges GOPLUS_APP_KEY + GOPLUS_APP_SECRET for a cached access_token", async () => {
    clearGoPlusTokenCache();
    let hits = 0;
    const mockGoPlus = Bun.serve({
      port: 0,
      async fetch(req) {
        hits++;
        const body = (await req.json()) as { app_key: string; time: number; sign: string };
        const expected = computeGoPlusSign(body.app_key, body.time, "my-secret");
        if (body.sign !== expected) {
          return Response.json({ code: 4010, message: "bad sign" });
        }
        return Response.json({
          code: 1,
          message: "OK",
          result: { access_token: "gp_tok_abc123", expires_in: 7200 },
        });
      },
    });
    try {
      const endpoint = `http://127.0.0.1:${mockGoPlus.port}/api/v1/token`;
      const t1 = await getGoPlusAccessToken({ appKey: "my-app", appSecret: "my-secret", tokenEndpoint: endpoint });
      const t2 = await getGoPlusAccessToken({ appKey: "my-app", appSecret: "my-secret", tokenEndpoint: endpoint });
      expect(t1).toBe("gp_tok_abc123");
      expect(t2).toBe("gp_tok_abc123");
      expect(hits).toBe(1); // second call served from cache
    } finally {
      clearGoPlusTokenCache();
      mockGoPlus.stop(true);
    }
  });
});

describe("x402 facilitator selection (Coinbase Bazaar indexing needs the authenticated CDP facilitator)", () => {
  // A throwaway Ed25519 key in the format CDP issues (base64 of seed || public key). Never used on a network.
  const throwawayCdpSecret = (() => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const seed = privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32);
    const pub = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
    return Buffer.concat([seed, pub]).toString("base64");
  })();
  const urlOf = (c: unknown) => (c as { url: string }).url;

  test("without CDP keys only the configured facilitator is used", () => {
    const clients = buildFacilitatorClients({ facilitatorUrl: "https://facilitator.example", cdpApiKeyId: "", cdpApiKeySecret: "" });
    expect(clients.map(urlOf)).toEqual(["https://facilitator.example"]);
  });

  test("with CDP keys the authenticated Coinbase facilitator comes first and the configured one is the fallback", async () => {
    const clients = buildFacilitatorClients({
      facilitatorUrl: "https://facilitator.example",
      cdpApiKeyId: "00000000-0000-4000-8000-000000000000",
      cdpApiKeySecret: throwawayCdpSecret,
    });
    expect(clients.map(urlOf)).toEqual(["https://api.cdp.coinbase.com/platform/v2/x402", "https://facilitator.example"]);
    const auth = await (clients[0] as HTTPFacilitatorClient).createAuthHeaders("settle");
    expect(auth.headers.Authorization).toMatch(/^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
    // The fallback is unauthenticated
    expect((await (clients[1] as HTTPFacilitatorClient).createAuthHeaders("settle")).headers.Authorization).toBeUndefined();
  });

  test("with CDP keys and FACILITATOR_URL already pointing at CDP there is a single authenticated client", () => {
    const clients = buildFacilitatorClients({
      facilitatorUrl: "https://api.cdp.coinbase.com/platform/v2/x402",
      cdpApiKeyId: "00000000-0000-4000-8000-000000000000",
      cdpApiKeySecret: throwawayCdpSecret,
    });
    expect(clients.length).toBe(1);
  });

  test("an injected facilitator client (tests) is used as-is", () => {
    const injected = new HTTPFacilitatorClient({ url: "https://injected.example" });
    expect(buildFacilitatorClients({ facilitatorClient: injected, cdpApiKeyId: "x", cdpApiKeySecret: "y" })).toEqual([injected]);
  });
});
