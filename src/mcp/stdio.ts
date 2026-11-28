#!/usr/bin/env bun
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createFirewallMcpServer } from "./server.ts";

async function main() {
  const server = createFirewallMcpServer();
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
