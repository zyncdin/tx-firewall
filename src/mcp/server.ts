import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { Hex } from "viem";
import { z } from "zod";
import { billingWaiver, withBillingNote, type BillingWaiver } from "../services/billing.ts";
import { executeTxBind } from "../services/binding.ts";
import {
  executeAddressRisk,
  executeTokenSafety,
  executeTxPreflight,
} from "../services/firewall.ts";
import { getDefaultWatchLeaseManager, type WatchLeaseManager } from "../services/watchLeases.ts";
import {
  EvmAddressSchema,
  EvmChainSchema,
  HexDataSchema,
  SupportedChainSchema,
  TxBindRequestSchema,
  TxPreflightRequestSchema,
  WatchLeaseCreateSchema,
  type CoverageReport,
} from "../types.ts";

export interface McpServerOptions {
  watchManager?: WatchLeaseManager;
  attesterPrivateKey?: Hex;
  /**
   * Called when a tool returns an UNKNOWN report the caller must not be charged for (upstream degradation or a
   * structural coverage gap). The HTTP layer uses it to answer with a non-2xx status so x402 skips settlement.
   */
  onBillingWaiver?: (waiver: BillingWaiver) => void;
}

/**
 * Factory creating a fresh McpServer per session/request.
 * Never share one McpServer instance across concurrent HTTP sessions.
 */
export function createFirewallMcpServer(opts: McpServerOptions = {}): McpServer {
  const watchManager = opts.watchManager ?? getDefaultWatchLeaseManager();
  const server = new McpServer({
    name: "tx-firewall",
    version: "2.0.0",
  });

  /** Serializes an advisory report, flagging (and reporting upward) reports the caller is not charged for. */
  const reportResult = <T extends { verdict: string; coverage?: CoverageReport }>(report: T) => {
    const waiver = billingWaiver(report);
    if (waiver) opts.onBillingWaiver?.(waiver);
    return {
      content: [{ type: "text" as const, text: JSON.stringify(withBillingNote(report, waiver), null, 2) }],
    };
  };

  server.registerTool(
    "tx_preflight",
    {
      description:
        "Simulate an unsigned EVM (Base, Arbitrum, Optimism, Ethereum), Solana (base64 tx), or TON (base64 BOC) transaction against live chain state BEFORE signing. Returns SAFE|WARN|BLOCK, net wallet asset deltas, hidden approval/Permit2/SetAuthority drains, and fee estimates.",
      inputSchema: z.object({
        chain: SupportedChainSchema.describe("Target chain: base | arbitrum | optimism | ethereum | solana | ton"),
        from: z.string().optional().describe("EVM sender address (required for EVM chains)"),
        to: z.string().optional().describe("EVM target address (required for EVM chains)"),
        data: z.string().optional().describe("EVM 0x-prefixed hex calldata (default '0x')"),
        value: z.string().optional().describe("EVM value in wei (default '0')"),
        gas: z.string().optional().describe("Optional EVM gas cap"),
        transactionBase64: z.string().optional().describe("Solana base64 serialized transaction (required for chain='solana')"),
        signer: z.string().optional().describe("Optional Solana signer pubkey for SOL balance diff"),
        bocBase64: z.string().optional().describe("TON external message base64 BOC (required for chain='ton')"),
        sender: z.string().optional().describe("Optional TON sender address for value flow diff"),
        ignoreSignatureCheck: z.boolean().optional().describe("TON only: skip signature check for unsigned BOC emulation (default true)"),
      }),
    },
    async (args) => {
      const parsed = TxPreflightRequestSchema.parse(args);
      return reportResult(await executeTxPreflight(parsed));
    }
  );

  server.registerTool(
    "token_safety",
    {
      description:
        "Run a live multi-block Buy->Approve->Sell honeypot simulation and authority/bytecode/Token-2022/Jetton rug scan on any token across Base, Arbitrum, Optimism, Ethereum, Solana, or TON.",
      inputSchema: z.object({
        chain: SupportedChainSchema.describe("Target chain: base | arbitrum | optimism | ethereum | solana | ton"),
        tokenAddress: z.string().min(20).describe("ERC-20 contract address, Solana SPL/Token-2022 mint, or TON Jetton Master address"),
        testAmountNative: z.string().optional().describe("Optional native test buy size (e.g. '0.005' ETH, '0.05' SOL, '1' TON)"),
      }),
    },
    async ({ chain, tokenAddress, testAmountNative }) => {
      return reportResult(await executeTokenSafety({ chain, tokenAddress, testAmountNative }));
    }
  );

  server.registerTool(
    "address_risk",
    {
      description:
        "Classify and risk-check any wallet, smart contract, proxy, Solana program, or TON account before interacting.",
      inputSchema: z.object({
        chain: SupportedChainSchema.describe("Target chain: base | arbitrum | optimism | ethereum | solana | ton"),
        address: z.string().min(20).describe("Address to inspect"),
      }),
    },
    async ({ chain, address }) => {
      return reportResult(await executeAddressRisk({ chain, address }));
    }
  );

  server.registerTool(
    "tx_bind",
    {
      description:
        "Binding EVM preflight: simulates an unsigned EVM transaction, derives strict on-chain balance & approval post-conditions, signs a fresh EIP-712 attestation, and returns ready-to-sign wrapped calldata for TxFirewallAccount (EIP-7702) or TxFirewallSafeGuard (Safe). Reverts atomically on-chain if execution deviates from simulation.",
      inputSchema: z.object({
        chain: EvmChainSchema.describe("Target EVM chain: base | arbitrum | optimism | ethereum"),
        from: EvmAddressSchema.describe("Delegated EIP-7702 EOA, TxFirewallAccount, or Safe wallet address"),
        to: EvmAddressSchema.describe("Underlying target contract"),
        data: HexDataSchema.optional().describe("0x-prefixed hex calldata (default '0x')"),
        value: z.string().optional().describe("Native wei value (default '0')"),
        mode: z.enum(["eip7702", "safe_guard"]).optional().describe("Wrapper mode (default 'eip7702')"),
        guardAddress: EvmAddressSchema.optional().describe("TxFirewallSafeGuard address (required when mode='safe_guard')"),
        requireAttestation: z.boolean().optional().describe("Use EIP-712 attested executeBound (default true)"),
        maxSlippageBps: z.number().int().min(0).max(5000).optional().describe("Max inflow slippage in bps (default 100)"),
        maxLossBufferBps: z.number().int().min(0).max(5000).optional().describe("Max extra outflow buffer in bps (default 100)"),
        ttlSeconds: z.number().int().min(10).max(600).optional().describe("Attestation validity window in seconds (default 60)"),
        protectedTokens: z.array(EvmAddressSchema).optional().describe("Additional ERC-20 tokens forbidden from losing balance"),
        allowWarn: z.boolean().optional().describe("Allow wrapping WARN verdicts (still refuses BLOCK and UNKNOWN)"),
      }),
    },
    async (args) => {
      const parsed = TxBindRequestSchema.parse(args);
      const result = await executeTxBind(parsed, { attesterPrivateKey: opts.attesterPrivateKey });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      };
    }
  );

  server.registerTool(
    "watch_lease_create",
    {
      description:
        "Create a 24h continuous post-trade watch lease for an EVM token (alerts on proxy upgrades, owner changes, honeypot sell-block, sell tax spikes, LP pulls >= 30%) or an ERC-20 approval (alerts on spender compromise/upgrade). Every alert includes ready-to-sign emergency exit or revoke calldata.",
      inputSchema: z.object({
        kind: z.enum(["token", "approval"]).describe("Watch a held token or an active ERC-20 approval"),
        chain: EvmChainSchema.describe("Target EVM chain: base | arbitrum | optimism | ethereum"),
        wallet: EvmAddressSchema.describe("Holder wallet address"),
        tokenAddress: EvmAddressSchema.describe("ERC-20 token address"),
        spender: EvmAddressSchema.optional().describe("Approved spender address (required when kind='approval')"),
        holderBalanceHint: z.string().optional().describe("Optional raw token balance hint for exit swap sizing"),
        durationHours: z.number().int().min(1).max(24).optional().describe("Lease duration in hours (1..24, default 24)"),
        checkIntervalSec: z.number().int().min(300).max(3600).optional().describe("Check cadence in seconds (300..3600, default 300)"),
        webhookUrl: z.string().url().optional().describe("Optional HTTPS webhook URL for HMAC-SHA256 signed push alerts"),
      }),
    },
    async (args) => {
      const parsed = WatchLeaseCreateSchema.parse(args);
      const result = await watchManager.createLease(parsed);
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      };
    }
  );

  return server;
}
