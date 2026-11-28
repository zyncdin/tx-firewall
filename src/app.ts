import { zValidator } from "@hono/zod-validator";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { secureHeaders } from "hono/secure-headers";
import { APP_CONFIG, CAIP2_BASE, CAIP2_SOLANA } from "./config.ts";
import { createFirewallMcpServer } from "./mcp/server.ts";
import {
  executeAddressRisk,
  executeTokenSafety,
  executeTxPreflight,
} from "./services/firewall.ts";
import { buildLlmsTxt, buildOpenApiSpec } from "./services/openapi.ts";
import {
  AddressRiskRequestSchema,
  TokenSafetyRequestSchema,
  TxPreflightRequestSchema,
} from "./types.ts";
import { createX402Middleware, type X402SetupOptions } from "./x402.ts";

export function createApp(x402Options?: X402SetupOptions) {
  const app = new Hono();

  app.use("*", secureHeaders());
  app.use(
    "*",
    cors({
      origin: "*",
      allowMethods: ["GET", "POST", "OPTIONS"],
      allowHeaders: [
        "Content-Type",
        "Authorization",
        "PAYMENT-SIGNATURE",
        "X-PAYMENT",
        "MCP-Session-Id",
      ],
      exposeHeaders: ["PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "X-PAYMENT-RESPONSE"],
    })
  );

  // Global error handler — never leak env variables or internal secrets
  app.onError((err, c) => {
    const message = err instanceof Error ? err.message : "Internal server error";
    const status = /invalid|missing|unsupported/i.test(message) ? 400 : 500;
    return c.json({ error: message }, status);
  });

  // ============================================================
  // Free Discovery & Health Endpoints
  // ============================================================
  app.get("/", (c) => {
    const baseUrl = APP_CONFIG.publicBaseUrl;
    return c.json({
      service: "tx-firewall",
      version: "1.0.0",
      description: "Deterministic 3-VM (EVM + Solana SVM + TON TVM) pre-sign transaction firewall & honeypot simulator",
      chains: ["base", "arbitrum", "optimism", "ethereum", "solana", "ton"],
      x402: {
        enabled: x402Options?.enabled ?? APP_CONFIG.x402Enabled,
        version: 2,
        networks: [CAIP2_BASE, CAIP2_SOLANA],
        prices: APP_CONFIG.prices,
      },
      endpoints: {
        txPreflight: `${baseUrl}/v1/tx/preflight`,
        tokenSafety: `${baseUrl}/v1/token/safety`,
        addressRisk: `${baseUrl}/v1/address/risk`,
        mcp: `${baseUrl}/mcp`,
        openApi: `${baseUrl}/openapi.json`,
        llmsTxt: `${baseUrl}/llms.txt`,
      },
    });
  });

  app.get("/health", (c) =>
    c.json({
      status: "ok",
      timestamp: new Date().toISOString(),
      x402Enabled: x402Options?.enabled ?? APP_CONFIG.x402Enabled,
    })
  );

  app.get("/openapi.json", (c) => c.json(buildOpenApiSpec()));
  app.get("/llms.txt", (c) => c.text(buildLlmsTxt()));
  app.get("/.well-known/x402.json", (c) =>
    c.json({
      x402Version: 2,
      name: "TxFirewall",
      description: "3-VM (EVM + Solana + TON) deterministic pre-sign transaction firewall & token honeypot simulator",
      openApiUrl: `${APP_CONFIG.publicBaseUrl}/openapi.json`,
      llmsTxtUrl: `${APP_CONFIG.publicBaseUrl}/llms.txt`,
      mcpUrl: `${APP_CONFIG.publicBaseUrl}/mcp`,
      resources: [
        { method: "POST", path: "/v1/tx/preflight", price: APP_CONFIG.prices.txPreflight },
        { method: "POST", path: "/v1/token/safety", price: APP_CONFIG.prices.tokenSafety },
        { method: "POST", path: "/v1/address/risk", price: APP_CONFIG.prices.addressRisk },
      ],
    })
  );

  // ============================================================
  // x402 v2 Payment Gate (Protects /v1/* when enabled)
  // ============================================================
  const x402Mw = createX402Middleware(x402Options);
  if (x402Mw) {
    app.use("/v1/*", x402Mw);
  }

  // ============================================================
  // Paid Core Endpoints (/v1/*)
  // ============================================================
  app.post(
    "/v1/tx/preflight",
    zValidator("json", TxPreflightRequestSchema, (result, c) => {
      if (!result.success) {
        return c.json({ error: "Invalid request payload", issues: result.error.issues }, 400);
      }
    }),
    async (c) => {
      const payload = c.req.valid("json");
      const report = await executeTxPreflight(payload);
      return c.json(report);
    }
  );

  app.post(
    "/v1/token/safety",
    zValidator("json", TokenSafetyRequestSchema, (result, c) => {
      if (!result.success) {
        return c.json({ error: "Invalid request payload", issues: result.error.issues }, 400);
      }
    }),
    async (c) => {
      const payload = c.req.valid("json");
      const report = await executeTokenSafety(payload);
      return c.json(report);
    }
  );

  app.post(
    "/v1/address/risk",
    zValidator("json", AddressRiskRequestSchema, (result, c) => {
      if (!result.success) {
        return c.json({ error: "Invalid request payload", issues: result.error.issues }, 400);
      }
    }),
    async (c) => {
      const payload = c.req.valid("json");
      const report = await executeAddressRisk(payload);
      return c.json(report);
    }
  );

  // ============================================================
  // Stateless Streamable HTTP MCP Endpoint (/mcp)
  // Fresh McpServer + Transport per request (never shared across sessions)
  // ============================================================
  app.post("/mcp", async (c) => {
    const queryParams = c.req.query();
    if (Object.keys(queryParams).some((k) => /\[\d{6,}\]/.test(k))) {
      return c.json({ error: "Invalid query parameters" }, 400);
    }

    const server = createFirewallMcpServer();
    const transport = new WebStandardStreamableHTTPServerTransport({
      enableJsonResponse: true,
    });
    transport.onerror = (err) => {
      console.error("[mcp] transport error:", err.message);
    };

    try {
      await server.connect(transport);
      return await transport.handleRequest(c.req.raw);
    } finally {
      await transport.close().catch(() => {});
      await server.close().catch(() => {});
    }
  });

  return app;
}
