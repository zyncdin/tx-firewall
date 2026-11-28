import { APP_CONFIG, CAIP2_BASE, CAIP2_SOLANA } from "../config.ts";

export function buildOpenApiSpec(baseUrl = APP_CONFIG.publicBaseUrl) {
  return {
    openapi: "3.1.0",
    info: {
      title: "TxFirewall — 3-VM Pre-Sign Transaction Firewall & Honeypot Simulator (x402)",
      version: "1.0.0",
      description:
        "Deterministic live-state transaction preflight simulation, multi-block Buy->Approve->Sell honeypot proofs, and contract/authority risk checks across EVM (Base, Arbitrum, Optimism, Ethereum), Solana (SVM), and TON (TVM). Monetized per-call via x402 v2 USDC micropayments.",
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/v1/tx/preflight": {
        post: {
          operationId: "txPreflight",
          summary: "Simulate an unsigned EVM, Solana, or TON transaction before signing",
          "x-x402-price": APP_CONFIG.prices.txPreflight,
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  oneOf: [
                    {
                      type: "object",
                      required: ["chain", "from", "to"],
                      properties: {
                        chain: { type: "string", enum: ["base", "arbitrum", "optimism", "ethereum"] },
                        from: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" },
                        to: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" },
                        data: { type: "string", default: "0x" },
                        value: { type: "string", default: "0" },
                        gas: { type: "string" },
                      },
                    },
                    {
                      type: "object",
                      required: ["chain", "transactionBase64"],
                      properties: {
                        chain: { type: "string", enum: ["solana"] },
                        transactionBase64: { type: "string" },
                        signer: { type: "string" },
                      },
                    },
                    {
                      type: "object",
                      required: ["chain", "bocBase64"],
                      properties: {
                        chain: { type: "string", enum: ["ton"] },
                        bocBase64: { type: "string" },
                        sender: { type: "string" },
                        ignoreSignatureCheck: { type: "boolean", default: true },
                      },
                    },
                  ],
                },
              },
            },
          },
          responses: {
            "200": { description: "Deterministic SAFE | WARN | BLOCK verdict with asset deltas and approval flags" },
            "402": { description: "x402 v2 Payment Required challenge (USDC on Base or Solana)" },
          },
        },
      },
      "/v1/token/safety": {
        post: {
          operationId: "tokenSafety",
          summary: "Live multi-block Buy->Approve->Sell honeypot proof and authority/bytecode rug scan across EVM, Solana, and TON",
          "x-x402-price": APP_CONFIG.prices.tokenSafety,
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["chain", "tokenAddress"],
                  properties: {
                    chain: { type: "string", enum: ["base", "arbitrum", "optimism", "ethereum", "solana", "ton"] },
                    tokenAddress: { type: "string" },
                    testAmountNative: { type: "string", description: "Optional test buy amount in native units (e.g. '0.005')" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Deterministic SAFE | WARN | BLOCK token verdict with round-trip sim proof" },
            "402": { description: "x402 v2 Payment Required challenge (USDC on Base or Solana)" },
          },
        },
      },
      "/v1/address/risk": {
        post: {
          operationId: "addressRisk",
          summary: "Fast contract/proxy/authority/scam classification across EVM, Solana, and TON",
          "x-x402-price": APP_CONFIG.prices.addressRisk,
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["chain", "address"],
                  properties: {
                    chain: { type: "string", enum: ["base", "arbitrum", "optimism", "ethereum", "solana", "ton"] },
                    address: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Deterministic SAFE | WARN | BLOCK address risk report" },
            "402": { description: "x402 v2 Payment Required challenge (USDC on Base or Solana)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = APP_CONFIG.publicBaseUrl): string {
  return [
    "# TxFirewall — 3-VM Pre-Sign Transaction Firewall & Honeypot Simulator (x402 v2)",
    "",
    "> Deterministic live-chain transaction simulation, multi-block Buy->Approve->Sell honeypot proofs, and contract/authority risk checks across EVM (Base, Arbitrum, Optimism, Ethereum), Solana (SVM), and TON (TVM).",
    "",
    "## Payment Protocol",
    "- Standard: x402 v2 (HTTP 402 Payment Required, instant USDC settlement, no API key or signup required)",
    `- Accepted Networks: Base USDC (${CAIP2_BASE}), Solana USDC (${CAIP2_SOLANA})`,
    `- Pricing: /v1/tx/preflight (${APP_CONFIG.prices.txPreflight}), /v1/token/safety (${APP_CONFIG.prices.tokenSafety}), /v1/address/risk (${APP_CONFIG.prices.addressRisk})`,
    "",
    "## Endpoints",
    `- POST ${baseUrl}/v1/tx/preflight — Simulate unsigned EVM calldata (eth_simulateV1 + debug_traceCall), Solana base64 tx (simulateTransaction), or TON base64 BOC (full async TVM trace tree emulation). Returns SAFE | WARN | BLOCK, assetDeltas, approvals, and riskFlags.`,
    `- POST ${baseUrl}/v1/token/safety — Live round-trip Buy->Approve->Sell simulation (EVM Block N->N+1 eth_simulateV1, Solana Jupiter + Token-2022 extensions, TON STON.fi + Jetton Master/scam checks). Returns SAFE | WARN | BLOCK, canBuy, canSell, roundTripLossBps, and rug flags.`,
    `- POST ${baseUrl}/v1/address/risk — Inspect EOA/contract/proxy/program/TON scam flags and dangerous bytecode selectors before interacting.`,
    "",
    "## Machine Discovery",
    `- OpenAPI 3.1: ${baseUrl}/openapi.json`,
    `- MCP Streamable HTTP: ${baseUrl}/mcp`,
    `- Health: ${baseUrl}/health`,
    "",
  ].join("\n");
}
