import { APP_CONFIG, CAIP2_BASE, CAIP2_SOLANA } from "../config.ts";

export function buildOpenApiSpec(baseUrl = APP_CONFIG.publicBaseUrl) {
  return {
    openapi: "3.1.0",
    info: {
      title: "TxFirewall — Binding EVM Preflight, Watch Leases & Fail-Closed 3-VM Security API (x402)",
      version: "2.1.0",
      description:
        "On-chain enforced Binding Preflight (EIP-7702 TxFirewallAccount & Safe Guard post-conditions + EIP-712 attestations), 24h Watch Leases with ready-to-sign emergency exit/revoke calldata, plus fail-closed live-state pre-sign simulation across EVM, Solana (SVM), and TON (TVM).",
      contact: {
        name: "TxFirewall",
        url: baseUrl,
        email: APP_CONFIG.contactEmail,
      },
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
            "200": { description: "Fail-closed SAFE | WARN | UNKNOWN | BLOCK verdict with coverage, asset deltas, and approval flags" },
            "501": { description: "UNKNOWN verdict caused by a structural coverage gap (no check exists for this input). Body carries the full report with billing.charged=false; x402 does not settle. Retrying will not help." },
            "503": { description: "UNKNOWN verdict caused by a degraded upstream dependency. Body carries the full report with billing.charged=false; x402 does not settle. Retry later." },
            "402": { description: "x402 v2 Payment Required challenge (USDC on Base or Solana)" },
            "429": { description: "Rate limit exceeded" },
          },
        },
      },
      "/v1/token/safety": {
        post: {
          operationId: "tokenSafety",
          summary: "Live EVM Buy->Approve->Sell simulation or Solana/TON mint-authority & DEX quote check",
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
                    testAmountNative: { type: "string", description: "Optional test buy size in native units (e.g. '0.005')" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Fail-closed SAFE | WARN | UNKNOWN | BLOCK verdict with explicit coverage & executionType" },
            "501": { description: "UNKNOWN verdict caused by a structural coverage gap (no check exists for this input). Body carries the full report with billing.charged=false; x402 does not settle. Retrying will not help." },
            "503": { description: "UNKNOWN verdict caused by a degraded upstream dependency. Body carries the full report with billing.charged=false; x402 does not settle. Retry later." },
            "402": { description: "x402 v2 Payment Required challenge (USDC on Base or Solana)" },
            "429": { description: "Rate limit exceeded" },
          },
        },
      },
      "/v1/address/risk": {
        post: {
          operationId: "addressRisk",
          summary: "OFAC/exploiter/drainer threat intelligence and contract/account classification across EVM, Solana, and TON",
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
            "200": { description: "Fail-closed SAFE | WARN | UNKNOWN | BLOCK address risk report with coverage" },
            "501": { description: "UNKNOWN verdict caused by a structural coverage gap (no check exists for this input). Body carries the full report with billing.charged=false; x402 does not settle. Retrying will not help." },
            "503": { description: "UNKNOWN verdict caused by a degraded upstream dependency. Body carries the full report with billing.charged=false; x402 does not settle. Retry later." },
            "402": { description: "x402 v2 Payment Required challenge (USDC on Base or Solana)" },
            "429": { description: "Rate limit exceeded" },
          },
        },
      },
      "/v1/tx/bind": {
        post: {
          operationId: "txBind",
          summary: "Binding EVM preflight: simulate, derive on-chain post-conditions, sign EIP-712 attestation, return wrapped calldata",
          "x-x402-price": APP_CONFIG.prices.txBind,
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["chain", "from", "to"],
                  properties: {
                    chain: { type: "string", enum: ["base", "arbitrum", "optimism", "ethereum"] },
                    from: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" },
                    to: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" },
                    data: { type: "string", default: "0x" },
                    value: { type: "string", default: "0" },
                    mode: { type: "string", enum: ["eip7702", "safe_guard"], default: "eip7702" },
                    guardAddress: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" },
                    requireAttestation: { type: "boolean", default: true },
                    maxSlippageBps: { type: "integer", default: 100 },
                    maxLossBufferBps: { type: "integer", default: 100 },
                    ttlSeconds: { type: "integer", default: 60 },
                    protectedTokens: { type: "array", items: { type: "string" } },
                    allowWarn: { type: "boolean", default: false },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Bound execution calldata + EIP-712 attestation + exact PostConditions (or bound=false refusal)" },
            "402": { description: "x402 v2 Payment Required challenge (USDC on Base or Solana)" },
            "429": { description: "Rate limit exceeded" },
          },
        },
      },
      "/v1/attester": {
        get: {
          operationId: "getAttester",
          summary: "Public EIP-712 attester address and domain metadata for TxFirewallAccount & TxFirewallSafeGuard configuration",
          security: [],
          responses: {
            "200": { description: "Public attester configuration" },
          },
        },
      },
      "/v1/watch/lease": {
        post: {
          operationId: "createWatchLease",
          summary: "Start a 24h continuous post-trade watch lease for a held EVM token or ERC-20 approval with ready-to-sign emergency exit/revoke alerts",
          "x-x402-price": APP_CONFIG.prices.watchLease,
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["kind", "chain", "wallet", "tokenAddress"],
                  properties: {
                    kind: { type: "string", enum: ["token", "approval"] },
                    chain: { type: "string", enum: ["base", "arbitrum", "optimism", "ethereum"] },
                    wallet: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" },
                    tokenAddress: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" },
                    spender: { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" },
                    durationHours: { type: "integer", default: 24 },
                    checkIntervalSec: { type: "integer", default: 300 },
                    webhookUrl: { type: "string", format: "uri" },
                  },
                },
              },
            },
          },
          responses: {
            "201": { description: "Watch lease created with baseline snapshot, pollToken, and free poll/check URLs" },
            "402": { description: "x402 v2 Payment Required challenge (USDC on Base or Solana)" },
          },
        },
      },
      "/v1/watch/lease/{id}": {
        get: {
          operationId: "getWatchLease",
          summary: "Free poll of active watch lease status, latest snapshot, and any alerts with ready-to-sign emergencyTx (requires pollToken)",
          security: [],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              description: "Watch lease identifier returned by POST /v1/watch/lease",
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": { description: "Current watch lease status and alerts" },
            "401": { description: "Missing or invalid pollToken" },
          },
        },
      },
      "/v1/watch/lease/{id}/check": {
        post: {
          operationId: "checkWatchLease",
          summary: "Trigger an on-demand re-check of an active watch lease (free during active lease; requires pollToken)",
          security: [],
          parameters: [
            {
              name: "id",
              in: "path",
              required: true,
              description: "Watch lease identifier returned by POST /v1/watch/lease",
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": { description: "Updated watch lease and newly triggered alerts" },
            "401": { description: "Missing or invalid pollToken" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = APP_CONFIG.publicBaseUrl): string {
  return [
    "# TxFirewall — Binding EVM Preflight, Watch Leases & Fail-Closed 3-VM Security API (x402 v2)",
    "",
    "> Enforce simulated transaction outcomes on-chain (EIP-7702 TxFirewallAccount & Safe Guard) instead of trusting advisory verdicts alone, plus 24h continuous post-trade Watch Leases with ready-to-sign emergency exit/revoke calldata, and fail-closed live-state simulation across EVM, Solana (SVM), and TON (TVM).",
    "",
    "## Core Defensible Primitives",
    `1. Binding Preflight (POST ${baseUrl}/v1/tx/bind — ${APP_CONFIG.prices.txBind}):`,
    "   - Simulates an unsigned EVM tx, derives strict balance/approval post-conditions (receive >= X, lose <= Y, protectedTokens cannot drop, maxAllowance capped), signs an EIP-712 attestation, and returns ready-to-sign executeBound / armAttestation calldata.",
    "   - Defeats simulation spoofing, block N+1 drainers, MEV sandwich slippage, and hidden approval upgrades atomically on-chain.",
    `   - Owners install TxFirewallAccount (EIP-7702 + restricted agent sessionKey) or TxFirewallSafeGuard (Safe v1.3/v1.4) pointing to GET ${baseUrl}/v1/attester so the agent CANNOT execute unattested transactions.`,
    `2. Watch Leases (POST ${baseUrl}/v1/watch/lease — ${APP_CONFIG.prices.watchLease} / 24h):`,
    "   - Continuously monitors held EVM tokens (proxy upgrades, owner changes, sellability/honeypot regressions, sell tax spikes >= +5%, LP pulls >= 30%) or active ERC-20 approvals (spender compromise / proxy upgrades).",
    "   - Every alert includes ready-to-sign emergencyTx calldata (approve(spender, 0) revoke or DEX approve+swap exit to WETH). Polling GET /v1/watch/lease/:id is free during the active lease.",
    "",
    "## Fail-Closed Verdict Semantics",
    "- SAFE: All required checks executed (`coverage.complete === true`) and passed.",
    "- WARN: Non-critical risk flags detected (e.g., bounded approval to untrusted contract, low liquidity, active admin). Review before signing.",
    "- UNKNOWN: One or more core checks could not run (`coverage.complete === false`). Never auto-approve blindly; /v1/tx/bind refuses to sign UNKNOWN.",
    "- BLOCK: Confirmed critical threat (tx revert, honeypot, sanctioned/exploiter/drainer address, ERC-20 approval to EOA, unlimited untrusted approval, Solana SetAuthority/Assign, TON async child failure). Abort immediately; /v1/tx/bind refuses to sign BLOCK.",
    "",
    "## Payment Protocol",
    "- Standard: x402 v2 (HTTP 402 Payment Required, instant USDC settlement, no API key required)",
    "- Not charged for non-answers: an UNKNOWN verdict from a degraded upstream returns HTTP 503, and an UNKNOWN from a structural coverage gap (e.g. arbitrary Solana wallet reputation, non-whitelisted TON Jetton) returns HTTP 501. Both carry the full JSON report with billing.charged=false — read the body.",
    "- /v1/tx/bind enforces owner policy read from the on-chain guard: an agent key can only spend assets the owner capped (setSpendCap; per-tx + rolling 24h) and only approve owner-allowlisted spenders (setSpenderAllowed). Policy refusals name the missing setting; only the account owner can change it.",
    `- Accepted Networks: Base USDC (${CAIP2_BASE}), Solana USDC (${CAIP2_SOLANA})`,
    `- Pricing: /v1/tx/preflight (${APP_CONFIG.prices.txPreflight}), /v1/tx/bind (${APP_CONFIG.prices.txBind}), /v1/watch/lease (${APP_CONFIG.prices.watchLease}), /v1/token/safety (${APP_CONFIG.prices.tokenSafety}), /v1/address/risk (${APP_CONFIG.prices.addressRisk}), /mcp tools/call (each tool priced like its REST endpoint)`,
    "",
    "## What Actually Executes (Honest Scope)",
    "- EVM /v1/tx/bind: Live eth_simulateV1 + EIP-712 attestation + on-chain atomic enforcement via TxFirewallAccount (EIP-7702/smart account) and TxFirewallSafeGuard (Safe). Solana/TON binding assertion programs are NOT yet shipped.",
    "- EVM /v1/watch/lease: Live EVM on-chain/DEX monitoring with SQLite persistence, SSRF-filtered webhooks, and ready-to-sign revoke/exit calldata.",
    "- EVM /v1/tx/preflight: Live eth_simulateV1(traceTransfers) + debug_traceCall (when RPC supports it) + OP Stack L1 fee + OFAC/GoPlus threat intel.",
    "- EVM /v1/token/safety: Live multi-block (Block N -> Block N+1) Buy->Approve->Sell via eth_simulateV1 on Uniswap V2/V3, Aerodrome V2/Slipstream, Velodrome V2, PancakeSwap V2/V3, Camelot V2 + bytecode/proxy scan.",
    "- Solana /v1/tx/preflight: Binary tx decode + live simulateTransaction + exact SOL and SPL/Token-2022 balance diffs + SetAuthority/Assign/Approve checks.",
    "- Solana /v1/token/safety: Live SPL/Token-2022 mint & extension inspection + Jupiter forward/reverse quote (QUOTE_ONLY — does not execute custom Token-2022 transferHook bytecode).",
    "- TON /v1/tx/preflight: Full async message-tree emulation via TonAPI /v2/traces/emulate + /v2/events/emulate with friendly/raw address normalization.",
    "- TON /v1/token/safety: TonAPI Jetton Master inspection + STON.fi pool quote (QUOTE_ONLY — unwhitelisted Jettons return UNKNOWN/WARN because pool quotes do not execute custom TEP-74 Jetton wallet bytecode).",
    "",
    "## Machine Discovery",
    `- Public Attester Metadata: ${baseUrl}/v1/attester`,
    `- OpenAPI 3.1: ${baseUrl}/openapi.json`,
    `- MCP Streamable HTTP: ${baseUrl}/mcp (initialize & tools/list free; tools/call x402-gated)`,
    `- Health: ${baseUrl}/health`,
    "",
  ].join("\n");
}
