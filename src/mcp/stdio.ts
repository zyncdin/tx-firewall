#!/usr/bin/env bun
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { x402Client, x402HTTPClient } from "@x402/core/client";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { z } from "zod";
import { CAIP2_BASE } from "../config.ts";
import { EvmAddressSchema, EvmChainSchema, SupportedChainSchema } from "../types.ts";
import {
  filterAcceptablePayments,
  isSafePaymentEndpoint,
  resolveMaxPaymentAtomic,
  type PaymentOption,
} from "./paymentPolicy.ts";

/**
 * Thin paying remote MCP client for npm / Smithery / OpenClaw / Claude / LangGraph.
 * Routes all tool calls to the hosted x402 API (TX_FIREWALL_URL) so the paywall is never bypassed.
 *
 * Environment variables:
 *   TX_FIREWALL_URL                Base URL of hosted TxFirewall API (default: http://localhost:4020)
 *   TX_FIREWALL_WALLET_PRIVATE_KEY Optional EVM private key (0x + 64 hex) to auto-sign Base USDC x402 v2 payments
 *   TX_FIREWALL_MAX_PAYMENT_USDC   Ceiling per auto-signed payment in USDC (default 0.05). Challenges above it are refused.
 *   TX_FIREWALL_PAYMENT_HEADER     Optional pre-signed x402 PAYMENT-SIGNATURE header value
 *
 * The wallet key is only ever used for Base USDC `exact` payments at or below the ceiling, over HTTPS (or localhost).
 */
const BASE_URL = (process.env.TX_FIREWALL_URL ?? "http://localhost:4020").replace(/\/+$/, "");
const MAX_PAYMENT_ATOMIC = resolveMaxPaymentAtomic(process.env.TX_FIREWALL_MAX_PAYMENT_USDC);

let cachedHttpClient: x402HTTPClient | null = null;

function getX402HttpClient(): x402HTTPClient | null {
  if (cachedHttpClient) return cachedHttpClient;
  const pk = (process.env.TX_FIREWALL_WALLET_PRIVATE_KEY ?? "").trim();
  if (!pk || !/^0x[0-9a-fA-F]{64}$/.test(pk)) return null;

  const account = privateKeyToAccount(pk as Hex);
  const coreClient = new x402Client().register(CAIP2_BASE, new ExactEvmScheme(account));
  cachedHttpClient = new x402HTTPClient(coreClient);
  return cachedHttpClient;
}

async function callRemoteEndpoint(path: string, body: Record<string, unknown>) {
  const url = `${BASE_URL}${path}`;
  const baseHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (process.env.TX_FIREWALL_PAYMENT_HEADER) {
    baseHeaders["PAYMENT-SIGNATURE"] = process.env.TX_FIREWALL_PAYMENT_HEADER;
  }

  let res = await fetch(url, {
    method: "POST",
    headers: baseHeaders,
    body: JSON.stringify(body),
  });

  // Automatically negotiate & pay x402 v2 challenge if TX_FIREWALL_WALLET_PRIVATE_KEY is configured
  if (res.status === 402) {
    const x402Http = getX402HttpClient();
    if (x402Http) {
      try {
        const errBody = await res.json().catch(() => undefined);
        const paymentRequired = x402Http.getPaymentRequiredResponse(
          (name) => res.headers.get(name),
          errBody
        );
        // Never sign whatever the server asks for: Base USDC only, HTTPS only, and under the configured ceiling
        if (!isSafePaymentEndpoint(BASE_URL)) {
          return {
            isError: true,
            content: [
              {
                type: "text" as const,
                text: `Refusing to auto-pay: TX_FIREWALL_URL (${BASE_URL}) is not HTTPS. A wallet key is only used against HTTPS endpoints (or localhost).`,
              },
            ],
          };
        }
        const { acceptable, refusal } = filterAcceptablePayments(
          (paymentRequired as { accepts?: PaymentOption[] }).accepts,
          MAX_PAYMENT_ATOMIC
        );
        if (refusal) {
          return { isError: true, content: [{ type: "text" as const, text: refusal }] };
        }
        const paymentPayload = await x402Http.createPaymentPayload({
          ...paymentRequired,
          accepts: acceptable,
        } as typeof paymentRequired);
        const paymentHeaders = x402Http.encodePaymentSignatureHeader(paymentPayload);

        res = await fetch(url, {
          method: "POST",
          headers: { ...baseHeaders, ...paymentHeaders },
          body: JSON.stringify(body),
        });
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: `x402 auto-payment failed: ${err instanceof Error ? err.message : String(err)}`,
            },
          ],
        };
      }
    }
  }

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
              endpoint: url,
              paymentRequiredHeader: paymentRequired,
              body: text,
              hint: "Set TX_FIREWALL_WALLET_PRIVATE_KEY (Base USDC wallet) to auto-pay x402 challenges, or pass TX_FIREWALL_PAYMENT_HEADER.",
            },
            null,
            2
          ),
        },
      ],
    };
  }

  // 501 / 503 with `billing.charged === false` is an uncharged UNKNOWN report, not a transport failure:
  // hand the report to the agent as a normal result so it can read the verdict and the reason.
  if (res.status === 501 || res.status === 503) {
    try {
      const parsed = JSON.parse(text) as { billing?: { charged?: boolean } };
      if (parsed.billing?.charged === false) {
        return { content: [{ type: "text" as const, text }] };
      }
    } catch {
      // fall through to the generic error
    }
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
    version: "2.1.0",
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
        "Binding EVM preflight via hosted TxFirewall x402 API ($0.015 USDC): simulates an unsigned EVM tx, signs an EIP-712 attestation, and returns ready-to-sign wrapped calldata enforcing simulated balance/approval post-conditions and owner policy on-chain.",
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
        "Create a 24h continuous post-trade watch lease (5-60 min cadence) via hosted TxFirewall x402 API ($0.02 USDC) with HMAC-signed webhooks and simulated emergency exit/revoke transactions.",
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
