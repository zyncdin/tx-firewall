---
name: tx-firewall
description: Binding EVM preflight (on-chain post-conditions + EIP-712 attestations for EIP-7702 & Safe Guard), 24h post-trade Watch Leases with ready-to-sign emergency exit/revoke calldata, and fail-closed 3-VM (EVM + Solana SVM + TON TVM) security API payable via x402 v2 USDC.
---

# TxFirewall Agent Skill

Use TxFirewall to **enforce simulated outcomes on-chain** before broadcasting EVM transactions, **monitor held tokens/approvals** for 24h after trading, and run **fail-closed pre-sign simulations** across Base, Arbitrum, Optimism, Ethereum, Solana, and TON.

## Payment (x402 v2 — No API Key Required)
- Protocol: HTTP `402 Payment Required` (`x402 v2`, `exact` scheme)
- Accepted settlement: **Base USDC (`eip155:8453`)** and **Solana USDC (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`)**
- Paid Endpoints:
  - `POST /v1/tx/bind` — `$0.015` USDC (Binding EVM preflight: returns on-chain enforced `executeBound` / `armAttestation` calldata + EIP-712 attestation)
  - `POST /v1/watch/lease` — `$0.02` USDC (24h Watch Lease for held EVM token or ERC-20 approval; polling `GET /v1/watch/lease/:id` is free during active lease)
  - `POST /v1/tx/preflight` — `$0.01` USDC (3-VM advisory simulation)
  - `POST /v1/token/safety` — `$0.015` USDC (3-VM token risk / EVM multi-block honeypot sim)
  - `POST /v1/address/risk` — `$0.005` USDC (OFAC/exploiter/drainer & bytecode scan)
  - `POST /mcp` (`tools/call`) — `$0.015` USDC (`initialize` and `tools/list` are free)
- Free Discovery: `GET /v1/attester` (returns public `attesterAddress` for guard setup), `GET /openapi.json`, `GET /llms.txt`.

## Recommended Agent Execution Loop
1. **Before buying a new token:** Call `POST /v1/token/safety`. Abort on `BLOCK`, require override on `WARN`/`UNKNOWN`.
2. **Before broadcasting any EVM transaction:** Call `POST /v1/tx/bind` (`mode: "eip7702"` or `"safe_guard"`).
   - If `bound === false`, **do NOT broadcast** (`refusedReason` explains why).
   - If `bound === true`, broadcast `wrappedTx` (`to`, `data`, `value`). Your account's `TxFirewallAccount` or `TxFirewallSafeGuard` will **revert atomically on-chain** if actual balance deltas or approvals deviate from the simulation (defeating block `N+1` simulation spoofing, drainers, and sandwich attacks).
3. **After entering a position or granting an approval:** Call `POST /v1/watch/lease` (`$0.02` / 24h) and poll `GET /v1/watch/lease/:id` (with `Authorization: Bearer <pollToken>`) or register an HTTPS `webhookUrl`. If an alert fires, inspect `alert.emergencyTx.transactions` for ready-to-sign revoke or exit calldata.

## Fail-Closed Decision Policy
- **`SAFE`**: All required checks ran (`coverage.complete === true`) and passed.
- **`WARN`**: Non-critical risk detected (e.g., bounded untrusted contract approval, low liquidity, active admin). `/v1/tx/bind` refuses `WARN` unless `allowWarn: true`.
- **`UNKNOWN`**: One or more required checks could not run (`coverage.complete === false`). Never assume safe; `/v1/tx/bind` strictly refuses `UNKNOWN`.
- **`BLOCK`**: Confirmed critical hazard (revert, honeypot, OFAC/exploiter/drainer, approval to EOA, unlimited untrusted approval, Solana `SetAuthority`/`Assign`, TON async child failure). Abort immediately; `/v1/tx/bind` strictly refuses `BLOCK`.

## Honest Execution Scope
- **Binding Preflight (`/v1/tx/bind`) & Watch Leases (`/v1/watch/lease`):** Live on **EVM** (`Base`, `Arbitrum`, `Optimism`, `Ethereum`). Solana/TON binding assertion programs are not yet shipped.
- **EVM preflight & token safety:** Real live-block `eth_simulateV1` execution (multi-block `N -> N+1` Buy → Approve → Sell across Uniswap V2/V3, Aerodrome V2/Slipstream, Velodrome V2, PancakeSwap V2/V3, Camelot V2) + proxy/bytecode + OFAC/GoPlus intel.
- **Solana:** Binary tx decode + live `simulateTransaction` + exact SOL & SPL/Token-2022 balance diffs; token safety uses live mint/extension audit + Jupiter quote (`QUOTE_ONLY`, does not execute custom `transferHook` bytecode).
- **TON:** Full async trace-tree emulation via TonAPI with friendly/raw address normalization; token safety uses Jetton Master audit + STON.fi quote (`QUOTE_ONLY`, unwhitelisted Jettons never return `SAFE`).
