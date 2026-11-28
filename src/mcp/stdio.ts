#!/usr/bin/env bun
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { EvmAddressSchema, EvmChainSchema, SupportedChainSchema } from "../types.ts";
import { createRemoteCaller, type ToolTextResult } from "./remoteClient.ts";

/**
 * Thin paying remote MCP client for npm / Smithery / OpenClaw / Claude / Cursor / LangGraph.
 * Routes all tool calls to the hosted x402 API (default: https://zyncd.app) so the paywall is never bypassed.
 *
 * Environment variables:
 *   TX_FIREWALL_URL                Base URL of hosted TxFirewall API (default: https://zyncd.app)
 *   TX_FIREWALL_WALLET_PRIVATE_KEY Optional EVM private key (0x + 64 hex) to auto-sign Base USDC x402 v2 payments
 *   TX_FIREWALL_MAX_PAYMENT_USDC   Ceiling per auto-signed payment in USDC (default 0.05). Challenges above it are refused.
 *   TX_FIREWALL_PAYMENT_HEADER     Optional pre-signed x402 PAYMENT-SIGNATURE header value
 *
 * The wallet key is only ever used for Base USDC `exact` payments at or below the ceiling, over HTTPS (or localhost).
 */
const BASE_URL = (process.env.TX_FIREWALL_URL ?? "https://zyncd.app").replace(/\/+$/, "");

const callRemoteEndpoint = createRemoteCaller({
  baseUrl: BASE_URL,
  walletPrivateKey: process.env.TX_FIREWALL_WALLET_PRIVATE_KEY,
  maxPaymentUsdc: process.env.TX_FIREWALL_MAX_PAYMENT_USDC,
  paymentHeader: process.env.TX_FIREWALL_PAYMENT_HEADER,
});

async function callFreeEndpoint(
  method: "GET" | "POST",
  path: string,
  pollToken?: string
): Promise<ToolTextResult> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (pollToken) headers["Authorization"] = `Bearer ${pollToken}`;
  const res = await fetch(`${BASE_URL}${path}`, { method, headers });
  const text = await res.text();
  if (!res.ok) {
    return { isError: true, content: [{ type: "text", text: `HTTP ${res.status}: ${text}` }] };
  }
  return { content: [{ type: "text", text }] };
}

function createThinClientMcpServer(): McpServer {
  const server = new McpServer({
    name: "tx-firewall",
    version: "2.1.0",
  });

  server.registerTool(
    "tx_preflight",
    {
      description:
        "Simulate an unsigned EVM (Base, Arbitrum, Optimism, Ethereum), Solana, or TON transaction via the hosted TxFirewall x402 API ($0.01 USDC) before signing. Returns SAFE | WARN | UNKNOWN | BLOCK with asset deltas, approvals, and coverage.",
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
        "Run live EVM multi-block (N -> N+1) Buy->Approve->Sell honeypot simulation or Solana/TON authority + DEX quote safety check via the hosted TxFirewall x402 API ($0.015 USDC). Returns SAFE | WARN | UNKNOWN | BLOCK.",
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
        "Check an EVM, Solana, or TON address against OFAC/exploiter/drainer threat intelligence and contract/EIP-7702 risk analysis via the hosted TxFirewall x402 API ($0.005 USDC).",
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
        "Binding EVM preflight via hosted TxFirewall x402 API ($0.015 USDC): simulates an unsigned EVM tx, checks on-chain owner policy, signs an EIP-712 attestation, and returns ready-to-sign wrapped calldata enforcing balance/approval post-conditions on-chain.",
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
        "Create a 24h continuous post-trade watch lease (5-60 min cadence) via hosted TxFirewall x402 API ($0.02 USDC) with HMAC-signed webhooks and simulated emergency exit/revoke transactions. Polling is free during the active lease.",
      inputSchema: z.object({
        kind: z.enum(["token", "approval"]),
        chain: EvmChainSchema,
        wallet: EvmAddressSchema,
        tokenAddress: EvmAddressSchema,
        spender: EvmAddressSchema.optional(),
        holderBalanceHint: z.string().optional(),
        durationHours: z.number().int().min(1).max(24).optional(),
        checkIntervalSec: z.number().int().min(300).max(3600).optional(),
        webhookUrl: z.string().url().optional(),
      }),
    },
    async (args) => callRemoteEndpoint("/v1/watch/lease", args)
  );

  server.registerTool(
    "watch_lease_status",
    {
      description:
        "Free poll of an active watch lease's status, latest snapshot, and alerts (including ready-to-sign emergencyTx calldata). Requires leaseId and pollToken returned by watch_lease_create.",
      inputSchema: z.object({
        leaseId: z.string().min(6),
        pollToken: z.string().min(10),
      }),
    },
    async ({ leaseId, pollToken }) =>
      callFreeEndpoint("GET", `/v1/watch/lease/${encodeURIComponent(leaseId)}`, pollToken)
  );

  server.registerTool(
    "watch_lease_check",
    {
      description:
        "Free on-demand re-check of an active watch lease (subject to server cooldown). Requires leaseId and pollToken returned by watch_lease_create.",
      inputSchema: z.object({
        leaseId: z.string().min(6),
        pollToken: z.string().min(10),
      }),
    },
    async ({ leaseId, pollToken }) =>
      callFreeEndpoint("POST", `/v1/watch/lease/${encodeURIComponent(leaseId)}/check`, pollToken)
  );

  server.registerTool(
    "attester_info",
    {
      description:
        "Free lookup of TxFirewall's public EIP-712 attester address and domain metadata for configuring TxFirewallAccount or TxFirewallSafeGuard.",
      inputSchema: z.object({}),
    },
    async () => callFreeEndpoint("GET", "/v1/attester")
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
