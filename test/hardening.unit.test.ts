import { describe, expect, test } from "bun:test";
import { createApp } from "../src/app.ts";
import { resolveForwardedClientIp } from "../src/middleware/rateLimit.ts";
import {
  filterAcceptablePayments,
  isSafePaymentEndpoint,
  parseUsdcToAtomic,
  resolveMaxPaymentAtomic,
} from "../src/mcp/paymentPolicy.ts";
import { billingWaiver, withBillingNote } from "../src/services/billing.ts";
import { WatchLeaseManager } from "../src/services/watchLeases.ts";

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
