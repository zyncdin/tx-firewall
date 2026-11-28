import { describe, expect, test } from "bun:test";
import { encodeErrorResult, parseAbi, type Hex } from "viem";
import { createApp } from "../src/app.ts";
import { analyzeEvmBytecode, decodeRevertData } from "../src/engines/evm/rpc.ts";
import { normalizeTonRawAddress } from "../src/engines/ton/preflight.ts";
import { lookupLocalThreat } from "../src/services/threatIntel.ts";
import { computeVerdict } from "../src/types.ts";
import { buildX402RoutesConfig } from "../src/x402.ts";

describe("Fail-Closed Verdict & Risk Scoring", () => {
  test("returns SAFE only when coverage is complete and no medium+ flags exist", () => {
    expect(computeVerdict([], { complete: true, checksExecuted: ["sim"], checksSkipped: [] })).toEqual({
      verdict: "SAFE",
      riskScore: 0,
    });
    expect(
      computeVerdict(
        [{ code: "ADDRESS_IS_EOA", severity: "INFO", message: "EOA" }],
        { complete: true, checksExecuted: ["sim"], checksSkipped: [] }
      )
    ).toEqual({ verdict: "SAFE", riskScore: 0 });
  });

  test("FAILS CLOSED to UNKNOWN (never SAFE) when coverage.complete is false", () => {
    const res = computeVerdict([], {
      complete: false,
      checksExecuted: ["evm_bytecode"],
      checksSkipped: [{ check: "evm_multiblock_roundtrip_sim", reason: "No pool found" }],
    });
    expect(res.verdict).toBe("UNKNOWN");
    expect(res.riskScore).toBe(0);
  });

  test("returns WARN for MEDIUM/HIGH flags even if coverage is incomplete", () => {
    const res = computeVerdict(
      [{ code: "LOW_LIQUIDITY", severity: "MEDIUM", message: "Low liq" }],
      { complete: false, checksExecuted: [], checksSkipped: [{ check: "x", reason: "y" }] }
    );
    expect(res.verdict).toBe("WARN");
    expect(res.riskScore).toBe(25);
  });

  test("returns BLOCK immediately on CRITICAL flag", () => {
    const res = computeVerdict(
      [{ code: "HONEYPOT_CANNOT_SELL", severity: "CRITICAL", message: "Cannot sell" }],
      { complete: true, checksExecuted: ["sim"], checksSkipped: [] }
    );
    expect(res.verdict).toBe("BLOCK");
    expect(res.riskScore).toBeGreaterThanOrEqual(75);
  });
});

describe("Threat Intelligence & TON Address Normalization", () => {
  test("matches local OFAC SDN, Tornado Cash, and Inferno Drainer addresses offline", () => {
    expect(lookupLocalThreat("ethereum", "0x098B716B8Aaf21512996dC57EB0615e2383E2f96")?.category).toBe("OFAC_SANCTIONED");
    expect(lookupLocalThreat("ethereum", "0xd90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b")?.category).toBe("MIXER");
    expect(lookupLocalThreat("base", "0x0000db5c8b030ae20308ac975898e09741e70000")?.category).toBe("DRAINER");
    expect(lookupLocalThreat("base", "0x2626664c2603336E57B271c5C0b26F421741e481")).toBeNull();
  });

  test("normalizes friendly TON EQ/UQ addresses to canonical raw 0:<hex> matching TonAPI", () => {
    const friendlyEq = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
    const raw = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe";
    expect(normalizeTonRawAddress(friendlyEq)).toBe(raw);
    expect(normalizeTonRawAddress(raw)).toBe(raw);
    expect(normalizeTonRawAddress("not-a-ton-address")).toBeNull();
  });
});

describe("EVM Bytecode & Revert Decoding", () => {
  test("detects PUSH4 dangerous selectors and real SELFDESTRUCT opcode", () => {
    const code = "0x6340c10f19638456cb59ff" as Hex;
    const analysis = analyzeEvmBytecode(code);
    expect(analysis.dangerousSelectors).toContain("mint(address,uint256)");
    expect(analysis.dangerousSelectors).toContain("pause()");
    expect(analysis.hasSelfdestructOpcode).toBe(true);
  });

  test("does NOT false-positive SELFDESTRUCT inside PUSH32 immediate bytes", () => {
    const code = ("0x7f" + "ff".repeat(32) + "00") as Hex;
    const analysis = analyzeEvmBytecode(code);
    expect(analysis.hasSelfdestructOpcode).toBe(false);
    expect(analysis.hasDelegatecallOpcode).toBe(false);
  });

  test("decodes standard Error(string) and custom error selectors", () => {
    const encoded = encodeErrorResult({
      abi: parseAbi(["error Error(string)"]),
      errorName: "Error",
      args: ["INSUFFICIENT_OUTPUT_AMOUNT"],
    });
    expect(decodeRevertData(encoded)).toBe("INSUFFICIENT_OUTPUT_AMOUNT");
    expect(decodeRevertData("0xdeadbeef00000000" as Hex)).toBe("CustomError(0xdeadbeef)");
  });
});

describe("x402 v2 Paywall Enforcement, MCP Gate & Rate Limiting", () => {
  test("builds dual-chain Base + Solana exact USDC routes including POST /mcp", () => {
    const routes = buildX402RoutesConfig(
      "0x1111111111111111111111111111111111111111",
      "So11111111111111111111111111111111111111112"
    ) as Record<string, any>;

    expect(Object.keys(routes).sort()).toEqual([
      "POST /mcp",
      "POST /v1/address/risk",
      "POST /v1/token/safety",
      "POST /v1/tx/bind",
      "POST /v1/tx/preflight",
      "POST /v1/watch/lease",
    ]);

    for (const key of [
      "POST /v1/tx/preflight",
      "POST /v1/tx/bind",
      "POST /v1/watch/lease",
      "POST /v1/token/safety",
      "POST /v1/address/risk",
    ]) {
      const route = routes[key];
      expect(route.accepts).toHaveLength(2);
      expect(route.accepts[0].network).toBe("eip155:8453");
      expect(route.accepts[1].network).toBe("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
      expect(route.extensions?.bazaar?.info?.input?.bodyType).toBe("json");
    }
  });

  test("gates BOTH /v1/* AND /mcp tools/call behind HTTP 402 while keeping tools/list free", async () => {
    const mockFacilitator: any = {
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

    const paidApp = createApp({
      x402: {
        enabled: true,
        basePayTo: "0x1111111111111111111111111111111111111111",
        facilitatorClient: mockFacilitator,
        syncFacilitatorOnStart: true,
      },
      disableRateLimit: true,
    });

    // 1. /v1/address/risk requires payment (402 + PAYMENT-REQUIRED header)
    const v1Res = await paidApp.request("/v1/address/risk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chain: "base", address: "0x2626664c2603336E57B271c5C0b26F421741e481" }),
    });
    expect(v1Res.status).toBe(402);
    expect(v1Res.headers.get("PAYMENT-REQUIRED")).toBeTruthy();

    // 2. /mcp tools/list stays free for discovery (200)
    const listRes = await paidApp.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as any;
    expect((listJson.result?.tools ?? []).map((t: any) => t.name).sort()).toEqual([
      "address_risk",
      "token_safety",
      "tx_bind",
      "tx_preflight",
      "watch_lease_create",
    ]);

    // 3. /mcp tools/call CANNOT bypass paywall (402 + PAYMENT-REQUIRED header!)
    const callRes = await paidApp.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "address_risk", arguments: { chain: "base", address: "0x2626664c2603336E57B271c5C0b26F421741e481" } },
      }),
    });
    expect(callRes.status).toBe(402);
    expect(callRes.headers.get("PAYMENT-REQUIRED")).toBeTruthy();

    // 4. /mcp JSON-RPC batch array is rejected with 400 BEFORE x402 (prevents packing N tool calls into 1 charge!)
    const batchRes = await paidApp.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify([
        { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "address_risk", arguments: {} } },
      ]),
    });
    expect(batchRes.status).toBe(400);
  });

  test("enforces sliding-window rate limiting keyed on socket IP (rotating X-Forwarded-For cannot bypass when trustProxy=false)", async () => {
    const limitedApp = createApp({
      x402: { enabled: false },
      rateLimitFreeRpm: 3,
      rateLimitPaidRpm: 3,
    });

    for (let i = 0; i < 3; i++) {
      const ok = await limitedApp.request("/", { headers: { "x-forwarded-for": `203.0.113.${10 + i}` } });
      expect(ok.status).toBe(200);
    }
    // Even with a fresh spoofed X-Forwarded-For IP, the 4th request MUST get 429!
    const blocked = await limitedApp.request("/", { headers: { "x-forwarded-for": "198.51.100.250" } });
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers.get("Retry-After"))).toBeGreaterThanOrEqual(1);
  });

  test("serves discovery routes, favicon, OpenAPI x402 metadata, and rejects malformed payloads with HTTP 400", async () => {
    const app = createApp({ x402: { enabled: false }, disableRateLimit: true });
    const [root, health, openapi, llms, wellKnown, faviconIco, faviconIcoHead, faviconSvg] = await Promise.all([
      app.request("/"),
      app.request("/health"),
      app.request("/openapi.json"),
      app.request("/llms.txt"),
      app.request("/.well-known/x402.json"),
      app.request("/favicon.ico"),
      app.request("/favicon.ico", { method: "HEAD" }),
      app.request("/favicon.svg"),
    ]);
    expect(root.status).toBe(200);
    expect(health.status).toBe(200);
    expect(openapi.status).toBe(200);
    expect(llms.status).toBe(200);
    expect(wellKnown.status).toBe(200);

    // Favicon ICO (multi-size 16x16 + 32x32) & SVG with cross-origin embedding allowed
    expect(faviconIco.status).toBe(200);
    expect(faviconIcoHead.status).toBe(200);
    expect(faviconIco.headers.get("content-type")).toBe("image/x-icon");
    expect(faviconIco.headers.get("cross-origin-resource-policy")).toBe("cross-origin");
    const icoBytes = new Uint8Array(await faviconIco.arrayBuffer());
    expect(icoBytes.slice(0, 6)).toEqual(new Uint8Array([0, 0, 1, 0, 2, 0])); // ICO magic + 2 images (16x16 & 32x32)
    expect(icoBytes[6]).toBe(16); // first entry width = 16
    expect(icoBytes[22]).toBe(32); // second entry width = 32

    expect(faviconSvg.status).toBe(200);
    expect(faviconSvg.headers.get("content-type")).toContain("image/svg+xml");
    expect(await faviconSvg.text()).toContain("<svg");

    // OpenAPI x402 directory discovery requirements: contact.email + security:[] on free endpoints
    const spec = (await openapi.json()) as any;
    expect(spec.info?.contact?.email).toMatch(/^[^@\s]+@[^@\s]+\.[^@\s]+$/);
    expect(spec.paths?.["/v1/attester"]?.get?.security).toEqual([]);
    expect(spec.paths?.["/v1/watch/lease/{id}"]?.get?.security).toEqual([]);
    expect(spec.paths?.["/v1/watch/lease/{id}"]?.get?.parameters?.[0]?.name).toBe("id");
    expect(spec.paths?.["/v1/watch/lease/{id}/check"]?.post?.security).toEqual([]);
    expect(spec.paths?.["/v1/watch/lease/{id}/check"]?.post?.parameters?.[0]?.name).toBe("id");
    // Paid endpoints stay x402-probed (no security: [] override)
    for (const paidPath of ["/v1/tx/preflight", "/v1/token/safety", "/v1/address/risk", "/v1/tx/bind", "/v1/watch/lease"]) {
      expect(spec.paths?.[paidPath]?.post?.security).toBeUndefined();
    }

    const bad = await app.request("/v1/tx/preflight", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chain: "base", from: "not-an-address", to: "0x123" }),
    });
    expect(bad.status).toBe(400);
  });
});
