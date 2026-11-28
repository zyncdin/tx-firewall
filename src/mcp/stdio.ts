#!/usr/bin/env bun
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { EvmAddressSchema, EvmChainSchema, SupportedChainSchema } from "../types.ts";

/**
 * Thin remote MCP client for publishing to npm / Smithery / OpenClaw / Claude.
 * Routes all tool calls to the hosted x402 API (TX_FIREWALL_URL) so the paywall is never bypassed.
 *
 * Environment variables:
 *   TX_FIREWALL_URL            Base URL of hosted TxFirewall API (default: http://localhost:4020)
 *   TX_FIREWALL_PAYMENT_HEADER Optional pre-signed x402 PAYMENT-SIGNATURE header value
 */
const BASE_URL = (process.env.TX_FIREWALL_URL ?? "http://localhost:4020").replace(/\/+$/, "");

async function callRemoteEndpoint(path: string, body: Record<string, unknown>) {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (process.env.TX_FIREWALL_PAYMENT_HEADER) {
    headers["PAYMENT-SIGNATURE"] = process.env.TX_FIREWALL_PAYMENT_HEADER;
  }

  const res = await fetch(`${BASE_URL}${path}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });

  const text = await res.text();
  if (res.status === 402) {
    const paymentRequired = res.headers.get("PAYMENT-REQUIRED") ?? res.headers.get("X-PAYMENT-REQUIRED");
    return {
      isError: true,
      content: [
        {
          type: "text" as const,
          text: JSON.stringify(
            {
              status: 402,
              error: "x402 Payment Required",
              endpoint: `${BASE_URL}${path}`,
              paymentRequiredHeader: paymentRequired,
              body: text,
              hint: "Use an x402-enabled client wallet (@x402/fetch) or provide PAYMENT-SIGNATURE via TX_FIREWALL_PAYMENT_HEADER.",
            },
            null,
            2
          ),
        },
      ],
    };
  }

  if (!res.ok) {
    return {
      isError: true,
      content: [{ type: "text" as const, text: `HTTP ${res.status}: ${text}` }],
    };
  }

  return {
    content: [{ type: "text" as const, text }],
  };
}

function createThinClientMcpServer(): McpServer {
  const server = new McpServer({
    name: "tx-firewall-client",
    version: "1.1.0",
  });

  server.registerTool(
    "tx_preflight",
    {
      description:
        "Simulate an unsigned EVM, Solana, or TON transaction via the hosted TxFirewall x402 API ($0.01 USDC) before signing. Returns SAFE | WARN | UNKNOWN | BLOCK.",
      inputSchema: z.object({
        chain: SupportedChainSchema,
        from: z.string().optional(),
        to: z.string().optional(),
        data: z.string().optional(),
        value: z.string().optional(),
        gas: z.string().optional(),
        transactionBase64: z.string().optional(),
        signer: z.string().optional(),
        bocBase64: z.string().optional(),
        sender: z.string().optional(),
        ignoreSignatureCheck: z.boolean().optional(),
      }),
    },
    async (args) => callRemoteEndpoint("/v1/tx/preflight", args)
  );

  server.registerTool(
    "token_safety",
    {
      description:
        "Run live EVM multi-block Buy->Approve->Sell simulation or Solana/TON authority + DEX quote safety check via the hosted TxFirewall x402 API ($0.015 USDC). Returns SAFE | WARN | UNKNOWN | BLOCK.",
      inputSchema: z.object({
        chain: SupportedChainSchema,
        tokenAddress: z.string().min(20),
        testAmountNative: z.string().optional(),
      }),
    },
    async (args) => callRemoteEndpoint("/v1/token/safety", args)
  );

  server.registerTool(
    "address_risk",
    {
      description:
        "Check an EVM, Solana, or TON address against OFAC/exploiter/drainer threat intelligence and contract risk analysis via the hosted TxFirewall x402 API ($0.005 USDC).",
      inputSchema: z.object({
        chain: SupportedChainSchema,
        address: z.string().min(20),
      }),
    },
    async (args) => callRemoteEndpoint("/v1/address/risk", args)
  );

  server.registerTool(
    "tx_bind",
    {
      description:
        "Binding EVM preflight via hosted TxFirewall x402 API ($0.015 USDC): simulates an unsigned EVM tx, signs an EIP-712 attestation, and returns ready-to-sign wrapped calldata enforcing simulated balance/approval post-conditions on-chain.",
      inputSchema: z.object({
        chain: EvmChainSchema,
        from: EvmAddressSchema,
        to: EvmAddressSchema,
        data: z.string().optional(),
        value: z.string().optional(),
        mode: z.enum(["eip7702", "safe_guard"]).optional(),
        guardAddress: EvmAddressSchema.optional(),
        requireAttestation: z.boolean().optional(),
        maxSlippageBps: z.number().int().min(0).max(5000).optional(),
        maxLossBufferBps: z.number().int().min(0).max(5000).optional(),
        ttlSeconds: z.number().int().min(10).max(600).optional(),
        protectedTokens: z.array(EvmAddressSchema).optional(),
        allowWarn: z.boolean().optional(),
      }),
    },
    async (args) => callRemoteEndpoint("/v1/tx/bind", args)
  );

  server.registerTool(
    "watch_lease_create",
    {
      description:
        "Create a 24h continuous post-trade watch lease via hosted TxFirewall x402 API ($0.02 USDC) with ready-to-sign emergency exit or approval-revoke transactions on rug/compromise alerts.",
      inputSchema: z.object({
        kind: z.enum(["token", "approval"]),
        chain: EvmChainSchema,
        wallet: EvmAddressSchema,
        tokenAddress: EvmAddressSchema,
        spender: EvmAddressSchema.optional(),
        holderBalanceHint: z.string().optional(),
        durationHours: z.number().int().min(1).max(168).optional(),
        webhookUrl: z.string().url().optional(),
      }),
    },
    async (args) => callRemoteEndpoint("/v1/watch/lease", args)
  );

  return server;
}

async function main() {
  const server = createThinClientMcpServer();
  const transport = new StdioServerTransport();
  transport.onerror = (err) => {
    console.error("[tx-firewall-mcp] transport error:", err.message);
  };
  await server.connect(transport);
}

main().catch((err) => {
  console.error("[tx-firewall-mcp] fatal:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
