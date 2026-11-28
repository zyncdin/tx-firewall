import { HTTPFacilitatorClient, type RoutesConfig } from "@x402/core/server";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import {
  bazaarResourceServerExtension,
  declareDiscoveryExtension,
} from "@x402/extensions/bazaar";
import { paymentMiddleware, x402ResourceServer } from "@x402/hono";
import { ExactSvmScheme } from "@x402/svm/exact/server";
import type { MiddlewareHandler } from "hono";
import { APP_CONFIG, CAIP2_BASE, CAIP2_SOLANA } from "./config.ts";

export interface X402SetupOptions {
  enabled?: boolean;
  facilitatorUrl?: string;
  basePayTo?: string;
  solanaPayTo?: string;
  syncFacilitatorOnStart?: boolean;
}

function buildAccepts(price: string, basePayTo: string, solanaPayTo: string) {
  const accepts: Array<{
    scheme: "exact";
    price: string;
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
        "Pre-sign 3-VM transaction firewall: simulates unsigned EVM calldata (Base/Arbitrum/Optimism/Ethereum), Solana base64 tx, or TON base64 BOC to return deterministic SAFE|WARN|BLOCK verdict, exact wallet asset deltas, hidden approval/Permit2/SetAuthority drains, and gas fees.",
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
              signer: { type: "string", description: "Optional Solana signer pubkey for SOL balance diff" },
              bocBase64: { type: "string", description: "TON external message base64 BOC (for chain='ton')" },
              sender: { type: "string", description: "Optional TON sender address for value flow attribution" },
            },
            required: ["chain"],
          },
          output: {
            example: {
              verdict: "SAFE",
              riskScore: 0,
              vm: "EVM",
              chain: "base",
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
        "Live multi-block Buy->Approve->Sell honeypot proof and admin/bytecode/Token-2022/Jetton rug scan across Base, Arbitrum, Optimism, Ethereum, Solana, and TON.",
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
              token: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", symbol: "USDC", decimals: 6 },
              roundTripSim: { attempted: true, canBuy: true, canSell: true, roundTripLossBps: 12 },
              riskFlags: [],
            },
          },
        }),
      },
    },

    "POST /v1/address/risk": {
      accepts: buildAccepts(APP_CONFIG.prices.addressRisk, basePayTo, solanaPayTo),
      description:
        "Fast pre-interaction address/contract/proxy/authority/scam classification across EVM (Base/Arbitrum/Optimism/Ethereum), Solana, and TON.",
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
              classification: "KNOWN_ROUTER",
              riskFlags: [],
            },
          },
        }),
      },
    },
  };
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

  const facilitatorClient = new HTTPFacilitatorClient({
    url: opts.facilitatorUrl ?? APP_CONFIG.facilitatorUrl,
  });

  const resourceServer = new x402ResourceServer(facilitatorClient)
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
