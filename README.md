# TxFirewall v2 — Binding EVM Preflight, Watch Leases & Fail-Closed 3-VM Security API (`x402 v2` + MCP)

Instead of only selling advisory verdicts, **TxFirewall v2** enforces simulated EVM transaction outcomes **atomically on-chain** via owner-installed guard modules (**EIP-7702 `TxFirewallAccount`** & **`TxFirewallSafeGuard`**), monitors held positions continuously with **24h Watch Leases** that return ready-to-sign emergency exit/revoke transactions, and ships a fail-closed 3-VM (**EVM + Solana SVM + TON TVM**) pre-sign security API payable via **x402 v2 USDC**.

---

## Core Defensible Primitives

### 1. Binding Preflight (`POST /v1/tx/bind` — `$0.015` USDC)
Simulates an unsigned EVM transaction (`Base`, `Arbitrum`, `Optimism`, `Ethereum`), derives exact on-chain **post-conditions** (`receive >= X`, `lose <= Y`, `protectedTokens` cannot drop, `maxAllowance` capped, `deadline` + `maxBlock`), signs a fresh **EIP-712 `ExecutionAttestation`**, and returns ready-to-sign wrapped calldata:
- **EIP-7702 / Smart Account (`contracts/src/TxFirewallAccount.sol`)**:
  - Owner keeps root key and issues a restricted **`sessionKey`** to the AI agent.
  - The agent `sessionKey` can **only** execute via `executeBound(...)`, which requires a valid fresh EIP-712 signature from TxFirewall (`GET /v1/attester`) and strictly forbids self-calls (`target == address(this)`).
  - Defeats **simulation spoofing** (honest at block `N`, drainer at block `N+1`), hidden approvals, MEV sandwich slippage, and silent balance drains **atomically on-chain**.
- **Safe v1.3/v1.4 Guard (`contracts/src/TxFirewallSafeGuard.sol`)**:
  - Implements Safe's ERC-165 Guard interface (`0xe6d7a83a`), blocks `delegatecall`, refuses any Safe transaction lacking an armed TxFirewall attestation, and verifies ETH + watched ERC-20 balance deltas across `checkTransaction → checkAfterExecution` using EIP-1153 transient storage.
- **Honest scope:** Binding preflight is currently **EVM-only** (`Base`, `Arbitrum`, `Optimism`, `Ethereum`). Solana & TON binding assertion programs are not yet shipped.

### 2. Continuous Watch Leases (`POST /v1/watch/lease` — `$0.02` USDC / 24h)
Solves post-trade "time-bomb" rug risk (proxy upgrades, tax flips, LP pulls, or compromised spenders after entry):
- **`kind: "token"`**: Monitors proxy implementation upgrades, owner transfers, sellability/honeypot regressions, sell tax spikes (`>= +500 bps` or `>= 15%`), and DEX liquidity pulls (`>= 30%`). Every alert embeds a **ready-to-sign emergency exit sequence** (`approve + DEX swap -> WETH`).
- **`kind: "approval"`**: Monitors approved spender bytecode/proxy upgrades and new OFAC/drainer threat intelligence flags while allowance `> 0`. Every alert embeds a **ready-to-sign `approve(spender, 0)` revocation transaction**.
- **Free polling during active lease:** `GET /v1/watch/lease/:id` and `POST /v1/watch/lease/:id/check` are authenticated via `pollToken` (Bearer or query param) and are NOT charged again by x402. Optional HTTPS push webhooks are SSRF-filtered.

---

## 3-VM Advisory & Intelligence Matrix

| VM | `POST /v1/tx/preflight` (`$0.01`) | `POST /v1/token/safety` (`$0.015`) | `POST /v1/address/risk` (`$0.005`) |
| :--- | :--- | :--- | :--- |
| **EVM** (`Base`, `Arb`, `OP`, `ETH`) | Live `eth_simulateV1(traceTransfers)` + `debug_traceCall` + OP Stack L1 fee + strict untrusted approval rules (EOA approvals → `BLOCK`, untrusted contracts → `WARN`) + OFAC/GoPlus intel | Strict ERC-20 check + live multi-block (`N → N+1`) Buy → Approve → Sell via `eth_simulateV1` (Uniswap V2/V3, Aerodrome V2/Slipstream, Velodrome V2, PancakeSwap V2/V3, Camelot V2) + proxy/bytecode scan | Local OFAC/Lazarus/Tornado/drainer registry + live GoPlus address security + EIP-1967/1167 proxy & bytecode scan |
| **Solana** (`SVM`) | Binary `@solana/web3.js` instruction decode (`SetAuthority`, `Assign`, `Approve`, `CloseAccount`) + live `simulateTransaction` + exact pre/post **SOL + SPL/Token-2022 balance diffs** | Live SPL / Token-2022 mint & extension audit (`mintAuthority`, `freezeAuthority`, `permanentDelegate`, `transferHook`, `transferFeeConfig`) + Jupiter quote (`QUOTE_ONLY`) | Account classification + local threat registry |
| **TON** (`TVM`) | Full async TVM trace-tree emulation via TonAPI `/v2/traces/emulate` + `/v2/events/emulate` with `@ton/core` friendly/raw address normalization + summed compute gas & node counts | TonAPI Jetton Master audit + STON.fi pool quote (`QUOTE_ONLY`; unwhitelisted Jettons never emit `SAFE`) | TonAPI account state, interfaces, code hash, and scam reputation |

> **Fail-Closed Guarantee:** `SAFE` is only emitted when `coverage.complete === true` and no medium/high/critical flags fire. `POST /v1/tx/bind` refuses to sign any `BLOCK`, `UNKNOWN`, or reverting transaction (and refuses `WARN` unless `allowWarn: true`).

---

## Payment Gate, MCP & Rate Limiting
- **x402 v2 (`@x402/hono`)** protects `POST /v1/tx/preflight`, `POST /v1/tx/bind`, `POST /v1/watch/lease`, `POST /v1/token/safety`, `POST /v1/address/risk`, and `POST /mcp` (`tools/call` & batches). Free discovery endpoints (`/`, `/health`, `/v1/attester`, `/openapi.json`, `/llms.txt`, `/.well-known/x402.json`, `/mcp` `initialize`/`tools/list`) and active lease polling (`GET /v1/watch/lease/:id` with `pollToken`) remain free.
- The stdio MCP CLI (`src/mcp/stdio.ts`) is a thin remote HTTP/x402 client pointing at `TX_FIREWALL_URL`.
- Built-in sliding-window per-IP rate limiting returns `429 Too Many Requests` + `Retry-After`.

---

## Quick Start & Verification

```bash
cp .env.example .env
bun run dev
```

```bash
bun run typecheck       # Strict TypeScript check
bun run test:contracts  # Foundry Solidity tests (TxFirewallAccount + TxFirewallSafeGuard)
bun run test            # Unit + paywall + Watch Leases + live local Anvil end-to-end binding tests
bun run test:live       # Live mainnet EVM / Solana / TON + adversarial corpus tests
```
