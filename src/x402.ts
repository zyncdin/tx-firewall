import { createFacilitatorConfig } from "@coinbase/x402";
import { type FacilitatorClient, HTTPFacilitatorClient, type RoutesConfig } from "@x402/core/server";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import {
  bazaarResourceServerExtension,
  declareDiscoveryExtension,
} from "@x402/extensions/bazaar";
import { paymentMiddleware, x402ResourceServer } from "@x402/hono";
import { ExactSvmScheme } from "@x402/svm/exact/server";
import { AsyncLocalStorage } from "node:async_hooks";
import type { MiddlewareHandler } from "hono";
import { APP_CONFIG, CAIP2_BASE, CAIP2_SOLANA } from "./config.ts";

export interface X402SetupOptions {
  enabled?: boolean;
  facilitatorUrl?: string;
  facilitatorClient?: FacilitatorClient;
  /** Coinbase CDP API key (id + secret). When both are set the authenticated CDP facilitator settles payments. */
  cdpApiKeyId?: string;
  cdpApiKeySecret?: string;
  basePayTo?: string;
  solanaPayTo?: string;
  syncFacilitatorOnStart?: boolean;
}

/**
 * The MCP tool being called on the current /mcp request. Set by the /mcp gate in app.ts (which has already parsed
 * the JSON-RPC body) so the x402 route can price each tool like its REST twin instead of charging one flat fee.
 */
export const mcpToolContext = new AsyncLocalStorage<{ tool: string | null }>();

/** MCP tool name -> price of the equivalent REST endpoint. Unknown tools fall back to PRICE_MCP_CALL. */
export function priceForMcpTool(tool: string | null | undefined): string {
  switch (tool) {
    case "tx_preflight":
      return APP_CONFIG.prices.txPreflight;
    case "tx_bind":
      return APP_CONFIG.prices.txBind;
    case "token_safety":
      return APP_CONFIG.prices.tokenSafety;
    case "address_risk":
      return APP_CONFIG.prices.addressRisk;
    case "watch_lease_create":
      return APP_CONFIG.prices.watchLease;
    default:
      return APP_CONFIG.prices.mcpCall;
  }
}

function buildAccepts(price: string | (() => string), basePayTo: string, solanaPayTo: string) {
  const accepts: Array<{
    scheme: "exact";
    price: string | (() => string);
    network: typeof CAIP2_BASE | typeof CAIP2_SOLANA;
    payTo: string;
  }> = [];

  if (basePayTo && /^0x[0-9a-fA-F]{40}$/.test(basePayTo) && !/^0x0+$/.test(basePayTo)) {
    accepts.push({
      scheme: "exact",
      price,
      network: CAIP2_BASE,
      payTo: basePayTo,
    });
  }
  if (solanaPayTo && solanaPayTo.trim().length >= 32) {
    accepts.push({
      scheme: "exact",
      price,
      network: CAIP2_SOLANA,
      payTo: solanaPayTo.trim(),
    });
  }
  return accepts;
}

export function buildX402RoutesConfig(basePayTo: string, solanaPayTo: string): RoutesConfig {
  return {
    "POST /v1/tx/preflight": {
      accepts: buildAccepts(APP_CONFIG.prices.txPreflight, basePayTo, solanaPayTo),
      description:
        "Live-state 3-VM pre-sign transaction firewall: simulates unsigned EVM calldata (Base/Arbitrum/Optimism/Ethereum via eth_simulateV1+debug_traceCall), Solana base64 tx (simulateTransaction + binary SPL/SOL diff), or TON base64 BOC (TonAPI traces/emulate). Fail-closed SAFE|WARN|UNKNOWN|BLOCK verdict.",
      mimeType: "application/json",
      extensions: {
        ...declareDiscoveryExtension({
          bodyType: "json",
          input: {
            chain: "base",
            from: "0x000000000000000000000000000000000000dEaD",
            to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            data: "0x095ea7b30000000000000000000000002626664c2603336e57b271c5c0b26f421741e48100000000000000000000000000000000000000000000000000000000000f4240",
            value: "0",
          },
          inputSchema: {
            type: "object",
            properties: {
              chain: {
                type: "string",
                enum: ["base", "arbitrum", "optimism", "ethereum", "solana", "ton"],
                description: "Target blockchain VM",
              },
              from: { type: "string", description: "EVM sender address (required for EVM chains)" },
              to: { type: "string", description: "EVM target contract/recipient address (required for EVM chains)" },
              data: { type: "string", description: "EVM hex calldata (0x-prefixed)" },
              value: { type: "string", description: "EVM native wei value as decimal or hex string" },
              transactionBase64: { type: "string", description: "Solana serialized base64 transaction (for chain='solana')" },
              signer: { type: "string", description: "Optional Solana signer pubkey (auto-derived from fee payer if omitted)" },
              bocBase64: { type: "string", description: "TON external message base64 BOC (for chain='ton')" },
              sender: { type: "string", description: "Optional TON sender address (raw '0:...' or friendly 'EQ...'/'UQ...')" },
            },
            required: ["chain"],
          },
          output: {
            example: {
              verdict: "SAFE",
              riskScore: 0,
              vm: "EVM",
              chain: "base",
              coverage: { complete: true, checksExecuted: ["evm_eth_simulateV1_traceTransfers"], checksSkipped: [] },
              simulation: { succeeded: true, method: "eth_simulateV1+debug_traceCall", gasUsed: "46102", latencyMs: 210 },
              assetDeltas: [],
              approvals: [],
              riskFlags: [],
            },
          },
        }),
      },
    },

    "POST /v1/token/safety": {
      accepts: buildAccepts(APP_CONFIG.prices.tokenSafety, basePayTo, solanaPayTo),
      description:
        "Fail-closed token risk check: live multi-block EVM Buy->Approve->Sell simulation (Uniswap V2/V3, Aerodrome V2/Slipstream, Velodrome, PancakeSwap, Camelot) + bytecode/proxy scan; Solana SPL/Token-2022 authority/extension audit + Jupiter quote; TON Jetton Master + STON.fi quote. Explicit coverage & UNKNOWN verdict when checks cannot run.",
      mimeType: "application/json",
      extensions: {
        ...declareDiscoveryExtension({
          bodyType: "json",
          input: {
            chain: "base",
            tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            testAmountNative: "0.005",
          },
          inputSchema: {
            type: "object",
            properties: {
              chain: {
                type: "string",
                enum: ["base", "arbitrum", "optimism", "ethereum", "solana", "ton"],
                description: "Target blockchain",
              },
              tokenAddress: { type: "string", description: "ERC-20 address, Solana SPL/Token-2022 mint, or TON Jetton Master address" },
              testAmountNative: { type: "string", description: "Optional native test buy size (e.g. '0.005' ETH, '0.05' SOL, '1' TON)" },
            },
            required: ["chain", "tokenAddress"],
          },
          output: {
            example: {
              verdict: "SAFE",
              riskScore: 0,
              vm: "EVM",
              chain: "base",
              coverage: { complete: true, checksExecuted: ["evm_multiblock_roundtrip_sim"], checksSkipped: [] },
              token: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", symbol: "USDC", decimals: 6 },
              roundTripSim: { attempted: true, executionType: "LIVE_VM_EXECUTION", canBuy: true, canSell: true, roundTripLossBps: 59 },
              riskFlags: [],
            },
          },
        }),
      },
    },

    "POST /v1/address/risk": {
      accepts: buildAccepts(APP_CONFIG.prices.addressRisk, basePayTo, solanaPayTo),
      description:
        "Fail-closed pre-interaction address risk check across EVM, Solana, and TON combining local OFAC/exploiter/drainer registry, live GoPlus address security, bytecode/proxy analysis, and TonAPI scam reputation.",
      mimeType: "application/json",
      extensions: {
        ...declareDiscoveryExtension({
          bodyType: "json",
          input: {
            chain: "base",
            address: "0x2626664c2603336E57B271c5C0b26F421741e481",
          },
          inputSchema: {
            type: "object",
            properties: {
              chain: {
                type: "string",
                enum: ["base", "arbitrum", "optimism", "ethereum", "solana", "ton"],
              },
              address: { type: "string", description: "Target wallet, contract, program, or TON account address" },
            },
            required: ["chain", "address"],
          },
          output: {
            example: {
              verdict: "SAFE",
              riskScore: 0,
              vm: "EVM",
              chain: "base",
              coverage: { complete: true, checksExecuted: ["ofac_local_threat_registry", "goplus_address_security"], checksSkipped: [] },
              classification: "KNOWN_ROUTER",
              riskFlags: [],
            },
          },
        }),
      },
    },

    "POST /v1/tx/bind": {
      accepts: buildAccepts(APP_CONFIG.prices.txBind, basePayTo, solanaPayTo),
      description:
        "Binding EVM preflight: simulates an unsigned EVM transaction (Base, Arbitrum, Optimism, Ethereum), derives strict on-chain balance/approval post-conditions, signs a fresh EIP-712 attestation, and returns ready-to-sign wrapped calldata for TxFirewallAccount (EIP-7702 / smart account) or TxFirewallSafeGuard (Safe v1.3/v1.4). Reverts atomically on-chain if actual execution deviates from simulation.",
      mimeType: "application/json",
      extensions: {
        ...declareDiscoveryExtension({
          bodyType: "json",
          input: {
            chain: "base",
            from: "0x000000000000000000000000000000000000dEaD",
            to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            data: "0x095ea7b30000000000000000000000002626664c2603336e57b271c5c0b26f421741e48100000000000000000000000000000000000000000000000000000000000f4240",
            value: "0",
            mode: "eip7702",
            maxSlippageBps: 100,
            ttlSeconds: 60,
          },
          inputSchema: {
            type: "object",
            properties: {
              chain: { type: "string", enum: ["base", "arbitrum", "optimism", "ethereum"] },
              from: { type: "string", description: "Delegated EIP-7702 EOA, TxFirewallAccount, or Safe address" },
              to: { type: "string", description: "Underlying target contract address" },
              data: { type: "string", description: "0x-prefixed calldata" },
              value: { type: "string", description: "Native wei value" },
              mode: { type: "string", enum: ["eip7702", "safe_guard"], description: "On-chain guard wrapper mode" },
              guardAddress: { type: "string", description: "TxFirewallSafeGuard address (required when mode='safe_guard')" },
              requireAttestation: { type: "boolean", description: "Wrap with EIP-712 attested executeBound (default true)" },
              maxSlippageBps: { type: "number", description: "Allowed slippage on positive inflows in bps (default 100)" },
              maxLossBufferBps: { type: "number", description: "Allowed extra outflow buffer in bps (default 100)" },
              ttlSeconds: { type: "number", description: "Attestation TTL in seconds (10..600, default 60)" },
              protectedTokens: { type: "array", items: { type: "string" }, description: "Extra ERC-20 tokens forbidden from decreasing" },
              allowWarn: { type: "boolean", description: "Allow wrapping WARN verdicts (never binds BLOCK or UNKNOWN)" },
            },
            required: ["chain", "from", "to"],
          },
          output: {
            example: {
              bound: true,
              mode: "eip7702",
              chain: "base",
              chainId: 8453,
              verdict: "SAFE",
              postConditions: { deadline: "1770000060", maxBlock: "25000015", nonce: "0", balances: [], approvals: [], nftApprovals: [] },
              attestation: { attester: "0x...", domainName: "TxFirewallAccount", signature: "0x..." },
              wrappedTx: { to: "0x...", data: "0x...", value: "0", entrypoint: "executeBound" },
            },
          },
        }),
      },
    },

    "POST /v1/watch/lease": {
      accepts: buildAccepts(APP_CONFIG.prices.watchLease, basePayTo, solanaPayTo),
      description:
        "24h continuous post-trade watch lease ($0.02 USDC): monitors a held EVM token (proxy upgrades, owner changes, sellability regression, sell tax spikes >= +5%, LP pulls >= 30%) or an active ERC-20 approval (spender compromise / proxy upgrade) and includes ready-to-sign emergency exit or revoke transactions in every alert. Polling GET /v1/watch/lease/:id is free during the active lease.",
      mimeType: "application/json",
      extensions: {
        ...declareDiscoveryExtension({
          bodyType: "json",
          input: {
            kind: "approval",
            chain: "base",
            wallet: "0x000000000000000000000000000000000000dEaD",
            tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            spender: "0x2626664c2603336E57B271c5C0b26F421741e481",
            durationHours: 24,
          },
          inputSchema: {
            type: "object",
            properties: {
              kind: { type: "string", enum: ["token", "approval"] },
              chain: { type: "string", enum: ["base", "arbitrum", "optimism", "ethereum"] },
              wallet: { type: "string", description: "Holder wallet address" },
              tokenAddress: { type: "string", description: "ERC-20 token contract address" },
              spender: { type: "string", description: "Approved spender address (required for kind='approval')" },
              holderBalanceHint: { type: "string", description: "Optional raw balance hint for emergency exit swap sizing" },
              durationHours: { type: "number", description: "Lease duration in hours (1..24, default 24)" },
              checkIntervalSec: { type: "number", description: "Background check interval in seconds (300..3600, default 300; max 288 checks)" },
              webhookUrl: { type: "string", description: "Optional HTTPS webhook URL for HMAC-SHA256 signed push alerts (SSRF-filtered)" },
            },
            required: ["kind", "chain", "wallet", "tokenAddress"],
          },
          output: {
            example: {
              lease: { id: "wl_abc123", kind: "approval", status: "ACTIVE", alerts: [] },
              pollToken: "wt_...",
              pollUrl: "https://api.example.com/v1/watch/lease/wl_abc123",
              checkUrl: "https://api.example.com/v1/watch/lease/wl_abc123/check",
            },
          },
        }),
      },
    },

    "POST /mcp": {
      // Priced per tool, identical to the matching REST endpoint (see priceForMcpTool)
      accepts: buildAccepts(() => priceForMcpTool(mcpToolContext.getStore()?.tool), basePayTo, solanaPayTo),
      description:
        "Paid Streamable HTTP MCP tools/call endpoint for tx_preflight, tx_bind, token_safety, address_risk, and watch_lease_create, each priced like its REST endpoint (initialize & tools/list remain free for discovery).",
      mimeType: "application/json",
    },
  };
}

const CDP_FACILITATOR_HOST = "api.cdp.coinbase.com";

/**
 * Facilitators in priority order. The x402 server uses the first one that supports a given network + scheme.
 *
 *  - With CDP_API_KEY_ID / CDP_API_KEY_SECRET: the authenticated Coinbase CDP facilitator comes first. Settling
 *    through it is what gets a route indexed in the Coinbase x402 Bazaar. FACILITATOR_URL (when it points somewhere
 *    else, e.g. PayAI) stays as the fallback, so a bad or revoked CDP key degrades to the fallback, not an outage.
 *  - Without CDP keys: FACILITATOR_URL only, exactly as before.
 */
export function buildFacilitatorClients(opts: X402SetupOptions = {}): FacilitatorClient[] {
  if (opts.facilitatorClient) return [opts.facilitatorClient];

  const url = opts.facilitatorUrl ?? APP_CONFIG.facilitatorUrl;
  const keyId = opts.cdpApiKeyId ?? APP_CONFIG.cdpApiKeyId;
  const keySecret = opts.cdpApiKeySecret ?? APP_CONFIG.cdpApiKeySecret;
  const hasCdpKeys = keyId.length > 0 && keySecret.length > 0;
  const urlIsCdp = url.includes(CDP_FACILITATOR_HOST);

  const clients: FacilitatorClient[] = [];
  if (hasCdpKeys) clients.push(new HTTPFacilitatorClient(createFacilitatorConfig(keyId, keySecret)));
  if (!hasCdpKeys || !urlIsCdp) clients.push(new HTTPFacilitatorClient({ url }));
  if (!hasCdpKeys && urlIsCdp) {
    console.warn(
      "[x402] FACILITATOR_URL points at the Coinbase CDP facilitator but CDP_API_KEY_ID / CDP_API_KEY_SECRET are not set; CDP rejects unauthenticated requests, so payments will fail."
    );
  }
  return clients;
}

export function createX402Middleware(opts: X402SetupOptions = {}): MiddlewareHandler | null {
  const enabled = opts.enabled ?? APP_CONFIG.x402Enabled;
  if (!enabled) return null;

  const basePayTo = opts.basePayTo ?? APP_CONFIG.basePayTo;
  const solanaPayTo = opts.solanaPayTo ?? APP_CONFIG.solanaPayTo;
  const routes = buildX402RoutesConfig(basePayTo, solanaPayTo);

  const hasAnyAccept = Object.values(routes).some(
    (r) => Array.isArray(r.accepts) && r.accepts.length > 0
  );
  if (!hasAnyAccept) {
    throw new Error(
      "X402_ENABLED=true requires at least one valid non-zero BASE_PAYTO_ADDRESS or SOLANA_PAYTO_ADDRESS"
    );
  }

  const resourceServer = new x402ResourceServer(buildFacilitatorClients(opts))
    .register(CAIP2_BASE, new ExactEvmScheme())
    .register(CAIP2_SOLANA, new ExactSvmScheme())
    .registerExtension(bazaarResourceServerExtension);

  return paymentMiddleware(
    routes,
    resourceServer,
    undefined,
    undefined,
    opts.syncFacilitatorOnStart ?? true
  );
}
