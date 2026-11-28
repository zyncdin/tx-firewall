import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  executeAddressRisk,
  executeTokenSafety,
  executeTxPreflight,
} from "../services/firewall.ts";
import { SupportedChainSchema, TxPreflightRequestSchema } from "../types.ts";

/**
 * Factory creating a fresh McpServer per session/request.
 * Never share one McpServer instance across concurrent HTTP sessions.
 */
export function createFirewallMcpServer(): McpServer {
  const server = new McpServer({
    name: "tx-firewall",
    version: "1.0.0",
  });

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
      const result = await executeTxPreflight(parsed);
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      };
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
      const result = await executeTokenSafety({ chain, tokenAddress, testAmountNative });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      };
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
      const result = await executeAddressRisk({ chain, address });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      };
    }
  );

  return server;
}
