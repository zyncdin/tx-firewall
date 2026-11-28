import { describe, expect, test } from "bun:test";
import { encodeErrorResult, parseAbi, type Hex } from "viem";
import { createApp } from "../src/app.ts";
import { analyzeEvmBytecode, decodeRevertData } from "../src/engines/evm/rpc.ts";
import { computeVerdict } from "../src/types.ts";
import { buildX402RoutesConfig } from "../src/x402.ts";

describe("Verdict & Risk Scoring", () => {
  test("returns SAFE for empty or INFO-only flags", () => {
    expect(computeVerdict([])).toEqual({ verdict: "SAFE", riskScore: 0 });
    expect(
      computeVerdict([{ code: "ADDRESS_IS_EOA", severity: "INFO", message: "EOA" }])
    ).toEqual({ verdict: "SAFE", riskScore: 0 });
  });

  test("returns WARN for MEDIUM/HIGH flags below 75", () => {
    const res = computeVerdict([
      { code: "LOW_LIQUIDITY", severity: "MEDIUM", message: "Low liq" },
    ]);
    expect(res.verdict).toBe("WARN");
    expect(res.riskScore).toBe(25);
  });

  test("returns BLOCK immediately on CRITICAL flag", () => {
    const res = computeVerdict([
      { code: "HONEYPOT_CANNOT_SELL", severity: "CRITICAL", message: "Cannot sell" },
    ]);
    expect(res.verdict).toBe("BLOCK");
    expect(res.riskScore).toBeGreaterThanOrEqual(75);
  });
});

describe("EVM Bytecode & Revert Decoding", () => {
  test("detects PUSH4 dangerous selectors and real SELFDESTRUCT opcode", () => {
    // PUSH4 0x40c10f19 (mint(address,uint256)) + PUSH4 0x8456cb59 (pause()) + SELFDESTRUCT (0xff)
    const code = "0x6340c10f19638456cb59ff" as Hex;
    const analysis = analyzeEvmBytecode(code);
    expect(analysis.dangerousSelectors).toContain("mint(address,uint256)");
    expect(analysis.dangerousSelectors).toContain("pause()");
    expect(analysis.hasSelfdestructOpcode).toBe(true);
  });

  test("does NOT false-positive SELFDESTRUCT inside PUSH32 immediate bytes", () => {
    // PUSH32 0xffff...ffff + STOP (0x00)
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

describe("x402 v2 Routes & Bazaar Discovery Extensions", () => {
  test("builds dual-chain Base + Solana exact USDC routes with Bazaar schemas", () => {
    const routes = buildX402RoutesConfig(
      "0x1111111111111111111111111111111111111111",
      "So11111111111111111111111111111111111111112"
    ) as Record<string, any>;

    expect(Object.keys(routes).sort()).toEqual([
      "POST /v1/address/risk",
      "POST /v1/token/safety",
      "POST /v1/tx/preflight",
    ]);

    for (const route of Object.values(routes)) {
      expect(route.accepts).toHaveLength(2);
      expect(route.accepts[0].network).toBe("eip155:8453");
      expect(route.accepts[1].network).toBe("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
      expect(route.extensions?.bazaar?.info?.input?.bodyType).toBe("json");
      expect(route.extensions?.bazaar?.schema).toBeDefined();
    }
  });
});

describe("HTTP App Discovery, Validation & Streamable MCP", () => {
  const app = createApp({ enabled: false });

  test("serves discovery metadata on /, /health, /openapi.json, /llms.txt, /.well-known/x402.json", async () => {
    const [root, health, openapi, llms, wellKnown] = await Promise.all([
      app.request("/"),
      app.request("/health"),
      app.request("/openapi.json"),
      app.request("/llms.txt"),
      app.request("/.well-known/x402.json"),
    ]);

    expect(root.status).toBe(200);
    expect(health.status).toBe(200);
    expect(openapi.status).toBe(200);
    expect(llms.status).toBe(200);
    expect(wellKnown.status).toBe(200);

    const spec = (await openapi.json()) as any;
    expect(spec.openapi).toBe("3.1.0");
    expect(spec.paths["/v1/tx/preflight"]).toBeDefined();
    expect(spec.paths["/v1/token/safety"]).toBeDefined();
    expect(spec.paths["/v1/address/risk"]).toBeDefined();

    const llmsText = await llms.text();
    expect(llmsText).toContain("x402 v2");
    expect(llmsText).toContain("/v1/tx/preflight");
  });

  test("rejects malformed payloads with HTTP 400 before simulation", async () => {
    const res = await app.request("/v1/tx/preflight", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chain: "base", from: "not-an-address", to: "0x123" }),
    });
    expect(res.status).toBe(400);
  });

  test("serves MCP Streamable HTTP tools/list cleanly with fresh server per request", async () => {
    const res = await app.request("/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: {},
      }),
    });

    expect(res.status).toBe(200);
    const json = (await res.json()) as any;
    const names = (json.result?.tools ?? []).map((t: any) => t.name).sort();
    expect(names).toEqual(["address_risk", "token_safety", "tx_preflight"]);
  });
});
