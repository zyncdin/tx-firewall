# TxFirewall Distribution & Zero-Cost Production Upgrade Checklist (`https://zyncd.app`)

Your API is live and verified with real Base USDC x402 v2 settlement at **`https://zyncd.app`**.
Follow these 3 zero-cost steps to maximize uptime and autonomous agent discovery.

---

## 1. Zero-Cost (`$0/mo`) Railway Reliability & Solana USDC Upgrades

Open **Railway → TxFirewall → Variables** and add these free-tier keys as you create them:

| Variable | Cost | Where to Get Free Key | Impact |
| :--- | :--- | :--- | :--- |
| `SOLANA_PAYTO_ADDRESS` | **$0** | Any Solana wallet you control (Phantom / Backpack / CLI) | Immediately unlocks **Solana USDC** payments via PayAI (`x402 v2 exact`, gasless `feePayer`) alongside Base USDC |
| `RPC_BASE`, `RPC_ARBITRUM`, `RPC_OPTIMISM`, `RPC_ETHEREUM` | **$0/mo** | [Alchemy Free Tier](https://www.alchemy.com/) (300M CU/mo across all 4 EVM chains) | Eliminates public RPC socket drops & 429s; keeps `eth_simulateV1` latency ~300–600ms |
| `RPC_SOLANA` | **$0/mo** | [Helius Free Tier](https://www.helius.dev/) (1M credits/mo) | Reliable `simulateTransaction` + Versioned v0 ALT resolution |
| `GOPLUS_APP_KEY`, `GOPLUS_APP_SECRET` | **$0/mo** | [GoPlus Developer Portal](https://gopluslabs.io/) | Auto-mints & caches GoPlus Bearer access tokens; prevents `4029` rate limits |
| `TONAPI_KEY` | **$0/mo** | [TonConsole / TonAPI](https://tonconsole.com/) | Raises TonAPI RPS limit for `/v2/traces/emulate` |

> **Keep existing Railway proxy variables:** `PUBLIC_BASE_URL=https://zyncd.app`, `X402_ENABLED=true`, `FACILITATOR_URL=https://facilitator.payai.network`, `TRUST_PROXY=true`, `TRUSTED_PROXY_HOPS=1`, `WATCH_DB_PATH=/data/watch-leases.sqlite`.

---

## 2. Publish `@zyncdin/tx-firewall-mcp` to npm (`npx -y @zyncdin/tx-firewall-mcp`)

The thin standalone client lives in `packages/mcp-client/` (bundled for Node >= 18 & Bun, zero server code, zero external runtime dependencies, defaults to `https://zyncd.app`).

```bash
# 1. Build the standalone Node/Bun CLI bundle
bun run build:mcp

# 2. Verify tarball contents (only dist/cli.mjs, README.md, SKILL.md, LICENSE, package.json)
cd packages/mcp-client
npm pack --dry-run

# 3. Log in to npm once & publish publicly
npm login
npm publish --access public
```

After publishing, test it on Node.js:
```bash
npx -y @zyncdin/tx-firewall-mcp
```

---

## 3. Submit to Autonomous Machine Directories (Zero Human Sales)

### A. x402 Protocol Directories (Immediate Agent Buyers)
1. **x402scan (`https://www.x402scan.com`)**
   - Register origin: **`https://zyncd.app`**
   - Discovery manifest: **`https://zyncd.app/.well-known/x402.json`**
   - Every endpoint already returns valid `x402Version: 2` + `extensions.bazaar` metadata with `https://zyncd.app/...` resource URLs.
2. **What Agents Buy (`https://whatagentsbuy.com`)**
   - Submit / run preflight grading on `https://zyncd.app` (checks `/openapi.json`, `/llms.txt`, `/.well-known/x402.json`, HTTP `402` challenge structure, and latency).

### B. MCP Server Registries (Claude / Cursor / OpenClaw / LangGraph Agents)
1. **Official MCP Registry (`https://registry.modelcontextprotocol.io`)**
   - Root [`server.json`](server.json) is ready (`io.github.zyncdin/tx-firewall`), declaring both the npm stdio package (`@zyncdin/tx-firewall-mcp`) and the hosted Streamable HTTP endpoint (`https://zyncd.app/mcp`).
   - Publish via the official `mcp-publisher` CLI after `npm publish`.
2. **Smithery (`https://smithery.ai`)**
   - Connect GitHub repo `https://github.com/zyncdin/tx-firewall` — root [`smithery.yaml`](smithery.yaml) is already configured.
   - Or register the hosted Streamable HTTP URL directly: `https://zyncd.app/mcp`.
3. **Glama (`https://glama.ai/mcp/servers`) & `mcp.so`**
   - Submit repo URL: `https://github.com/zyncdin/tx-firewall`
   - Remote MCP URL: `https://zyncd.app/mcp`
   - npm package: `@zyncdin/tx-firewall-mcp`
   - Suggested short description:
     > Fail-closed 3-VM (Base, Arbitrum, Optimism, Ethereum, Solana, TON) pre-sign transaction firewall, live multi-block EVM honeypot simulator, on-chain Binding Preflight, and 24h Watch Leases with ready-to-sign emergency exit/revoke calldata. Payable per call in USDC via x402 v2 (no API key required; uncharged on UNKNOWN).

### C. Agent Skill Registries (OpenClaw / AgentKit)
- Point directly to raw [`SKILL.md`](https://raw.githubusercontent.com/zyncdin/tx-firewall/master/SKILL.md) and [`https://zyncd.app/llms.txt`](https://zyncd.app/llms.txt).

### D. Free Uptime Monitoring
- Add `https://zyncd.app/health` to **UptimeRobot** or **BetterStack** (free tier, 5-minute ping) so you are alerted immediately if Railway restarts or an upstream breaks.
