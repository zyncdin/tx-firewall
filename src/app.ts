import { zValidator } from "@hono/zod-validator";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { secureHeaders } from "hono/secure-headers";
import type { Hex } from "viem";
import { APP_CONFIG, CAIP2_BASE, CAIP2_SOLANA } from "./config.ts";
import { redactUpstreamUrls } from "./engines/evm/rpc.ts";
import { createFirewallMcpServer } from "./mcp/server.ts";
import { createRateLimiter } from "./middleware/rateLimit.ts";
import { billingWaiver, withBillingNote, type BillingWaiver } from "./services/billing.ts";
import { executeTxBind, getAttesterInfo } from "./services/binding.ts";
import { FAVICON_ICO, FAVICON_SVG } from "./services/favicon.ts";
import {
  executeAddressRisk,
  executeTokenSafety,
  executeTxPreflight,
} from "./services/firewall.ts";
import { buildLlmsTxt, buildOpenApiSpec } from "./services/openapi.ts";
import { getDefaultWatchLeaseManager, type WatchLeaseManager } from "./services/watchLeases.ts";
import {
  AddressRiskRequestSchema,
  TokenSafetyRequestSchema,
  TxBindRequestSchema,
  TxPreflightRequestSchema,
  WatchLeaseCreateSchema,
} from "./types.ts";
import { createX402Middleware, mcpToolContext, type X402SetupOptions } from "./x402.ts";

export interface AppOptions {
  x402?: X402SetupOptions;
  rateLimitFreeRpm?: number;
  rateLimitPaidRpm?: number;
  disableRateLimit?: boolean;
  trustProxy?: boolean;
  trustedProxyHops?: number;
  clientIpHeader?: string;
  watchManager?: WatchLeaseManager;
  attesterPrivateKey?: Hex;
}


const FREE_MCP_DISCOVERY_METHODS = new Set([
  "initialize",
  "notifications/initialized",
  "ping",
  "tools/list",
]);

/** Poll tokens are bearer secrets: accepted only in the Authorization header, never in the URL (URLs get logged). */
function extractPollToken(authHeader: string | undefined): string | null {
  if (authHeader && authHeader.toLowerCase().startsWith("bearer ")) {
    const t = authHeader.slice(7).trim();
    if (t) return t;
  }
  return null;
}

const MISSING_POLL_TOKEN = "Missing pollToken: pass it as 'Authorization: Bearer <pollToken>' (it is not accepted in the URL)";

export function createApp(options?: X402SetupOptions | AppOptions) {
  // Backwards-compatible signature: accepts either X402SetupOptions directly or { x402, ... }
  const appOpts: AppOptions =
    options &&
    ("x402" in options ||
      "rateLimitFreeRpm" in options ||
      "disableRateLimit" in options ||
      "watchManager" in options ||
      "attesterPrivateKey" in options)
      ? (options as AppOptions)
      : { x402: options as X402SetupOptions | undefined };

  const x402Options = appOpts.x402;
  const watchManager = appOpts.watchManager ?? getDefaultWatchLeaseManager();
  const app = new Hono();

  app.use("*", secureHeaders({ crossOriginResourcePolicy: "cross-origin" }));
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
      exposeHeaders: [
        "PAYMENT-REQUIRED",
        "PAYMENT-RESPONSE",
        "X-PAYMENT-RESPONSE",
        "X-RateLimit-Limit",
        "X-RateLimit-Remaining",
        "X-RateLimit-Reset",
        "Retry-After",
      ],
    })
  );

  if (!appOpts.disableRateLimit) {
    const proxyOpts = {
      trustProxy: appOpts.trustProxy ?? APP_CONFIG.trustProxy,
      trustedProxyHops: appOpts.trustedProxyHops ?? APP_CONFIG.trustedProxyHops,
      clientIpHeader: appOpts.clientIpHeader ?? (APP_CONFIG.clientIpHeader || undefined),
    };
    const freeLimiter = createRateLimiter({
      limit: appOpts.rateLimitFreeRpm ?? APP_CONFIG.rateLimitFreeRpm,
      keyPrefix: "free",
      ...proxyOpts,
    });
    const paidLimiter = createRateLimiter({
      limit: appOpts.rateLimitPaidRpm ?? APP_CONFIG.rateLimitPaidRpm,
      keyPrefix: "paid",
      ...proxyOpts,
    });
    app.use("/v1/*", paidLimiter);
    app.use("/mcp", paidLimiter);
    app.use("/", freeLimiter);
    app.use("/openapi.json", freeLimiter);
    app.use("/llms.txt", freeLimiter);
    app.use("/.well-known/*", freeLimiter);
  }

  // Global error handler — strictly scrub upstream RPC URLs/keys and never leak internal secrets
  app.onError((err, c) => {
    const rawMessage = err instanceof Error ? err.message : "Internal server error";
    const message = redactUpstreamUrls(rawMessage);
    const status = /invalid|missing|unsupported|forbidden/i.test(message) ? 400 : 500;
    return c.json({ error: message }, status);
  });

  // ============================================================
  // Free Discovery & Health Endpoints
  // ============================================================
  app.get("/", (c) => {
    const baseUrl = APP_CONFIG.publicBaseUrl;
    return c.json({
      service: "tx-firewall",
      version: "2.0.0",
      description:
        "Binding EVM preflight (on-chain post-conditions + EIP-712 attestations for EIP-7702 & Safe Guard), continuous post-trade Watch Leases with ready-to-sign emergency exit/revoke txs, and fail-closed 3-VM (EVM + Solana SVM + TON TVM) security API",
      chains: ["base", "arbitrum", "optimism", "ethereum", "solana", "ton"],
      bindingChains: ["base", "arbitrum", "optimism", "ethereum"],
      verdicts: ["SAFE", "WARN", "UNKNOWN", "BLOCK"],
      x402: {
        enabled: x402Options?.enabled ?? APP_CONFIG.x402Enabled,
        version: 2,
        networks: [CAIP2_BASE, CAIP2_SOLANA],
        prices: APP_CONFIG.prices,
      },
      endpoints: {
        txPreflight: `${baseUrl}/v1/tx/preflight`,
        txBind: `${baseUrl}/v1/tx/bind`,
        attester: `${baseUrl}/v1/attester`,
        watchLease: `${baseUrl}/v1/watch/lease`,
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

  app.get("/favicon.ico", (c) => {
    c.header("Content-Type", "image/x-icon");
    c.header("Cache-Control", "public, max-age=86400");
    return c.body(FAVICON_ICO);
  });

  app.get("/favicon.svg", (c) => {
    c.header("Content-Type", "image/svg+xml; charset=utf-8");
    c.header("Cache-Control", "public, max-age=86400");
    return c.body(FAVICON_SVG);
  });

  app.get("/openapi.json", (c) => c.json(buildOpenApiSpec()));
  app.get("/llms.txt", (c) => c.text(buildLlmsTxt()));
  app.get("/.well-known/x402.json", (c) =>
    c.json({
      x402Version: 2,
      name: "TxFirewall",
      description:
        "Binding EVM preflight with on-chain post-conditions (EIP-7702 & Safe Guard), 24h Watch Leases with emergency exit/revoke calldata, and fail-closed 3-VM pre-sign security API",
      openApiUrl: `${APP_CONFIG.publicBaseUrl}/openapi.json`,
      llmsTxtUrl: `${APP_CONFIG.publicBaseUrl}/llms.txt`,
      mcpUrl: `${APP_CONFIG.publicBaseUrl}/mcp`,
      attesterUrl: `${APP_CONFIG.publicBaseUrl}/v1/attester`,
      resources: [
        { method: "POST", path: "/v1/tx/preflight", price: APP_CONFIG.prices.txPreflight },
        { method: "POST", path: "/v1/tx/bind", price: APP_CONFIG.prices.txBind },
        { method: "POST", path: "/v1/watch/lease", price: APP_CONFIG.prices.watchLease },
        { method: "POST", path: "/v1/token/safety", price: APP_CONFIG.prices.tokenSafety },
        { method: "POST", path: "/v1/address/risk", price: APP_CONFIG.prices.addressRisk },
        {
          method: "POST",
          path: "/mcp",
          price: "per tool",
          toolPrices: {
            tx_preflight: APP_CONFIG.prices.txPreflight,
            tx_bind: APP_CONFIG.prices.txBind,
            token_safety: APP_CONFIG.prices.tokenSafety,
            address_risk: APP_CONFIG.prices.addressRisk,
            watch_lease_create: APP_CONFIG.prices.watchLease,
          },
          note: "tools/call only, priced like the matching REST endpoint; initialize & tools/list are free",
        },
      ],
    })
  );

  // Free discovery endpoint returning the public EIP-712 attester address for guard setup
  app.get("/v1/attester", (c) => c.json(getAttesterInfo(appOpts.attesterPrivateKey)));

  // ============================================================
  // Always reject JSON-RPC batch arrays on /mcp BEFORE x402 so callers cannot pack N tools/call into 1 charge!
  // ============================================================
  app.use("/mcp", async (c, next) => {
    if (c.req.method !== "POST") return next();
    let parsed: unknown;
    try {
      parsed = await c.req.raw.clone().json();
    } catch {
      return c.json({ error: "Invalid JSON-RPC payload" }, 400);
    }
    if (Array.isArray(parsed)) {
      return c.json(
        { error: "JSON-RPC batch requests are disabled on /mcp; send one request per HTTP call so x402 settles per tool invocation" },
        400
      );
    }
    return next();
  });

  // ============================================================
  // x402 v2 Payment Gate (Protects /v1/* AND /mcp tools/call!)
  // ============================================================
  const x402Mw = createX402Middleware(x402Options);
  if (x402Mw) {
    app.use("/v1/*", x402Mw);
    app.use("/mcp", async (c, next) => {
      if (c.req.method !== "POST") return next();
      let rpcMethod = "";
      let toolName: string | null = null;
      try {
        const parsed = (await c.req.raw.clone().json()) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed) && "method" in parsed) {
          rpcMethod = String((parsed as { method?: unknown }).method ?? "");
          const name = (parsed as { params?: { name?: unknown } }).params?.name;
          if (rpcMethod === "tools/call" && typeof name === "string") toolName = name;
        }
      } catch {
        return c.json({ error: "Invalid JSON-RPC payload" }, 400);
      }

      if (FREE_MCP_DISCOVERY_METHODS.has(rpcMethod)) {
        return next();
      }
      // Price the call like the matching REST endpoint (the x402 route reads the tool from this context)
      return mcpToolContext.run({ tool: toolName }, () => x402Mw(c, next));
    });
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
      // UNKNOWN from upstream degradation (503) or a structural coverage gap (501) is returned non-2xx so x402 does not charge
      const waiver = billingWaiver(report);
      return c.json(withBillingNote(report, waiver), waiver?.status ?? 200);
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
      const waiver = billingWaiver(report);
      return c.json(withBillingNote(report, waiver), waiver?.status ?? 200);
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
      const waiver = billingWaiver(report);
      return c.json(withBillingNote(report, waiver), waiver?.status ?? 200);
    }
  );

  app.post(
    "/v1/tx/bind",
    zValidator("json", TxBindRequestSchema, (result, c) => {
      if (!result.success) {
        return c.json({ error: "Invalid request payload", issues: result.error.issues }, 400);
      }
    }),
    async (c) => {
      const payload = c.req.valid("json");
      const bound = await executeTxBind(payload, {
        attesterPrivateKey: appOpts.attesterPrivateKey,
      });
      return c.json(bound);
    }
  );

  app.post(
    "/v1/watch/lease",
    zValidator("json", WatchLeaseCreateSchema, (result, c) => {
      if (!result.success) {
        return c.json({ error: "Invalid request payload", issues: result.error.issues }, 400);
      }
    }),
    async (c) => {
      const payload = c.req.valid("json");
      const created = await watchManager.createLease(payload, APP_CONFIG.publicBaseUrl);
      return c.json(created, 201);
    }
  );

  // Free polling & on-demand check for active watch leases (authenticated by pollToken, NOT x402-charged again)
  app.get("/v1/watch/lease/:id", (c) => {
    const id = c.req.param("id");
    const pollToken = extractPollToken(c.req.header("Authorization"));
    if (!pollToken) {
      return c.json({ error: MISSING_POLL_TOKEN }, 401);
    }
    const lease = watchManager.getLease(id, pollToken);
    if (!lease) {
      return c.json({ error: "Watch lease not found or invalid pollToken" }, 401);
    }
    return c.json({ lease });
  });

  app.post("/v1/watch/lease/:id/check", async (c) => {
    const id = c.req.param("id");
    const pollToken = extractPollToken(c.req.header("Authorization"));
    if (!pollToken) {
      return c.json({ error: MISSING_POLL_TOKEN }, 401);
    }
    const res = await watchManager.checkLeaseNow(id, pollToken);
    if (!res) {
      return c.json({ error: "Watch lease not found or invalid pollToken" }, 401);
    }
    return c.json(res);
  });

  // ============================================================
  // Stateless Streamable HTTP MCP Endpoint (/mcp)
  // Fresh McpServer + Transport per request; tools/call gated by x402 when enabled
  // ============================================================
  app.post("/mcp", async (c) => {
    const queryParams = c.req.query();
    if (Object.keys(queryParams).some((k) => /\[\d{6,}\]/.test(k))) {
      return c.json({ error: "Invalid query parameters" }, 400);
    }

    // A tool that returns an uncharged UNKNOWN report (see services/billing.ts) records the waiver here, and the
    // HTTP status is rewritten below so the x402 middleware skips settlement for this call too.
    let mcpWaiver: BillingWaiver | null = null;
    const server = createFirewallMcpServer({
      watchManager,
      attesterPrivateKey: appOpts.attesterPrivateKey,
      onBillingWaiver: (w) => {
        mcpWaiver = w;
      },
    });
    const transport = new WebStandardStreamableHTTPServerTransport({
      enableJsonResponse: true,
    });
    transport.onerror = (err) => {
      console.error("[mcp] transport error:", err.message);
    };

    try {
      await server.connect(transport);
      const res = await transport.handleRequest(c.req.raw);
      const waiver = mcpWaiver as BillingWaiver | null;
      if (waiver && res.status < 400) {
        return new Response(res.body, { status: waiver.status, headers: res.headers });
      }
      return res;
    } finally {
      await transport.close().catch(() => {});
      await server.close().catch(() => {});
    }
  });

  return app;
}
