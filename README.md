# TxFirewall — 3-VM Pre-Sign Transaction Firewall & Honeypot Simulator (`x402 v2` + MCP)

Deterministic, live-state security preflight API for autonomous AI agents across **3 Virtual Machines**:
- **EVM (`Base`, `Arbitrum`, `Optimism`, `Ethereum`)** — `eth_simulateV1` (`traceTransfers: true`, multi-block `N -> N+1` Buy → Approve → Sell round-trip) + `debug_traceCall` + EIP-1967/1167 proxy & bytecode selector scan + OP Stack L1 fee accounting.
- **Solana (`SVM`)** — native `simulateTransaction` + SOL delta & `SetAuthority`/`Assign`/`Approve` drainer detection + SPL/Token-2022 extension audit (`permanentDelegate`, `transferHook`, `transferFeeConfig`, `freezeAuthority`) + live Jupiter forward/reverse round-trip check.
- **TON (`TVM`)** — full asynchronous message-tree emulation via TonAPI `/v2/traces/emulate` + `value_flow` balance diffs + bounced child failure detection + Jetton Master & STON.fi round-trip swap checks.

Monetized per-call in **Base USDC (`eip155:8453`)** and **Solana USDC (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`)** via official **x402 v2** (`@x402/hono`) with Coinbase CDP Bazaar `declareDiscoveryExtension` schemas, `/openapi.json`, `/llms.txt`, and a stateless Streamable HTTP + stdio **MCP server**.

## Quick Start

```bash
cp .env.example .env
bun run dev
```

### Run Tests
```bash
bun run typecheck   # Strict TypeScript check
bun run test        # Fast offline unit tests (scoring, bytecode, x402 schemas, MCP)
bun run test:live   # Real live-chain integration tests against Base, Solana, and TON
```

### Run Standalone MCP Server (stdio)
```bash
bun run mcp
```

## Production Launch Checklist (x402 v2)
1. Set `X402_ENABLED=true`, `PUBLIC_BASE_URL=https://your-domain.com`, and your real non-zero `BASE_PAYTO_ADDRESS` and/or `SOLANA_PAYTO_ADDRESS` in `.env`.
2. Configure production RPCs (`RPC_BASE`, `RPC_ARBITRUM`, `RPC_OPTIMISM`, `RPC_ETHEREUM`, `RPC_SOLANA`, optional `TONAPI_KEY`).
3. Deploy behind HTTPS (e.g., `$10–$20/mo` VPS with Caddy or Railway/Fly.io).
4. Execute one real `$0.01` x402 call per endpoint so the Coinbase CDP / PayAI facilitator indexes all 3 endpoints + schemas into the **x402 Bazaar**.
5. Submit your live domain to **`whatagentsbuy.com`** for independent ground-truth grading (`A+` / Preflight `CLEAR`).
6. Publish the companion MCP package & `SKILL.md` to npm, GitHub, Official MCP Registry, Smithery, and PulseMCP.
