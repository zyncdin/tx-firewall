---
name: tx-firewall
description: Deterministic 3-VM (EVM + Solana SVM + TON TVM) pre-sign transaction firewall, multi-block honeypot simulator, and contract risk scanner payable per-call via x402 v2 USDC micropayments.
---

# TxFirewall Agent Skill

Use TxFirewall **before** signing any on-chain transaction or swapping an unknown token on **Base, Arbitrum, Optimism, Ethereum, Solana, or TON**.

## Payment (x402 v2 — No API Key Required)
- Protocol: HTTP `402 Payment Required` (`x402 v2`, `exact` scheme)
- Accepted settlement: **Base USDC (`eip155:8453`)** and **Solana USDC (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`)**
- Prices:
  - `POST /v1/tx/preflight` — `$0.01` USDC
  - `POST /v1/token/safety` — `$0.015` USDC
  - `POST /v1/address/risk` — `$0.005` USDC

## Decision Policy
Gate every on-chain execution on the returned `verdict`:
- `SAFE`: Proceed normally.
- `WARN`: Review `riskFlags[]` (e.g., active mint authority, low liquidity, upgradeable proxy) against your risk tolerance before signing.
- `BLOCK`: **Abort immediately.** Do not sign or broadcast.

## Endpoints

### 1. Pre-Sign Transaction Firewall (`POST /v1/tx/preflight`)
Simulate an unsigned transaction on live state to check reverts, net wallet balance deltas, unlimited approvals, Permit2 hijacks, Solana `SetAuthority` drainers, or TON async child bounces.

- **EVM body:** `{ "chain": "base", "from": "0x...", "to": "0x...", "data": "0x...", "value": "0" }`
- **Solana body:** `{ "chain": "solana", "transactionBase64": "...", "signer": "..." }`
- **TON body:** `{ "chain": "ton", "bocBase64": "...", "sender": "...", "ignoreSignatureCheck": true }`

### 2. Live Token Honeypot & Rug Proof (`POST /v1/token/safety`)
Runs a multi-block Buy (`Block N`) → Approve + Sell (`Block N+1`) simulation on EVM (`eth_simulateV1`), Jupiter round-trip + Token-2022 extension scan on Solana, or STON.fi round-trip + Jetton Master scan on TON.

- **Body:** `{ "chain": "base" | "arbitrum" | "optimism" | "ethereum" | "solana" | "ton", "tokenAddress": "...", "testAmountNative": "0.005" }`

### 3. Pre-Interaction Address Risk (`POST /v1/address/risk`)
Fast EOA/contract/proxy/program/TON scam classification.

- **Body:** `{ "chain": "...", "address": "..." }`
