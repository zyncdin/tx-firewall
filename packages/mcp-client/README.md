# `@zyncdin/tx-firewall-mcp`

Thin **x402 v2** paying MCP client for **[TxFirewall (`https://zyncd.app`)](https://zyncd.app)** — fail-closed 3-VM (**EVM + Solana SVM + TON TVM**) pre-sign transaction firewall, live multi-block EVM honeypot simulator, on-chain Binding Preflight, and 24h post-trade Watch Leases.

No API keys or subscriptions required. Pay per call in **Base USDC** via x402 v2 with built-in spend ceiling protection (`TX_FIREWALL_MAX_PAYMENT_USDC=0.05` default), and **never get charged** for `UNKNOWN` non-answers (`HTTP 501` / `503` with `billing.charged === false`).

---

## Quick Start (Claude Desktop, Cursor, OpenClaw, LangGraph)

```json
{
  "mcpServers": {
    "tx-firewall": {
      "command": "npx",
      "args": ["-y", "@zyncdin/tx-firewall-mcp"],
      "env": {
        "TX_FIREWALL_WALLET_PRIVATE_KEY": "0xYOUR_SMALL_BASE_USDC_WALLET_KEY",
        "TX_FIREWALL_MAX_PAYMENT_USDC": "0.05"
      }
    }
  }
}
```

Or connect directly via **Streamable HTTP MCP** (no npm install required):
- Endpoint: **`https://zyncd.app/mcp`** (`initialize` and `tools/list` are free; `tools/call` is x402-gated per tool).

---

## Tools & Pricing (Base USDC via x402 v2)

| Tool | Price | Description |
| :--- | :--- | :--- |
| `tx_preflight` | `$0.01` | Live-state pre-sign simulation across Base, Arbitrum, Optimism, Ethereum, Solana (with ALT resolution), and TON |
| `token_safety` | `$0.015` | Live multi-block (`N → N+1`) EVM Buy → Approve → Sell honeypot proof, or Solana/TON authority + DEX quote (`QUOTE_ONLY`) |
| `address_risk` | `$0.005` | Local OFAC/Lazarus/Tornado/drainer registry + GoPlus intel + EIP-7702 delegate & proxy inspection |
| `tx_bind` | `$0.015` | Binding EVM preflight: signs EIP-712 attestation + returns on-chain enforced post-condition calldata (`TxFirewallAccount` / `TxFirewallSafeGuard`) |
| `watch_lease_create` | `$0.02` | 24h continuous post-trade monitor for held EVM tokens (proxy upgrades, tax spikes, LP pulls) or approvals, with HMAC-signed webhooks & simulated emergency exit/revoke calldata |
| `watch_lease_status` | **Free** | Poll an active watch lease & alerts using its `pollToken` |
| `watch_lease_check` | **Free** | Trigger an on-demand re-check on an active watch lease |
| `attester_info` | **Free** | Fetch TxFirewall's public EIP-712 `attesterAddress` and domain metadata |

---

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `TX_FIREWALL_URL` | `https://zyncd.app` | Hosted TxFirewall API base URL |
| `TX_FIREWALL_WALLET_PRIVATE_KEY` | *(optional)* | Dedicated small Base USDC wallet private key (`0x...`) for automatic x402 EIP-3009 signing (no Base ETH needed) |
| `TX_FIREWALL_MAX_PAYMENT_USDC` | `0.05` | Hard per-call USDC cap; client refuses any 402 challenge above this ceiling |
| `TX_FIREWALL_PAYMENT_HEADER` | *(optional)* | Pre-signed x402 `PAYMENT-SIGNATURE` header (if managing payments externally) |

## Links
- Live API & Discovery: `https://zyncd.app/.well-known/x402.json`
- OpenAPI 3.1: `https://zyncd.app/openapi.json`
- LLMs.txt: `https://zyncd.app/llms.txt`
- Source & Contracts: `https://github.com/zyncdin/tx-firewall`
