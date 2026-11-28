---
name: tx-firewall
description: Binding EVM preflight (on-chain post-conditions + EIP-712 attestations for EIP-7702 & Safe Guard), 24h post-trade Watch Leases with ready-to-sign emergency exit/revoke calldata, and fail-closed 3-VM (EVM + Solana SVM + TON TVM) security API payable via x402 v2 USDC.
---

# TxFirewall Agent Skill

Use TxFirewall to **enforce simulated outcomes on-chain** before broadcasting EVM transactions, **monitor held tokens/approvals** for 24h after trading, and run **fail-closed pre-sign simulations** across Base, Arbitrum, Optimism, Ethereum, Solana, and TON.

## Hosted Production Endpoint & MCP
- Live Base URL: **`https://zyncd.app`**
- Streamable HTTP MCP: **`https://zyncd.app/mcp`**
- Stdio MCP Client (Node >= 18 & Bun): `npx -y @zyncdin/tx-firewall-mcp` (defaults to `https://zyncd.app`; set `TX_FIREWALL_WALLET_PRIVATE_KEY` to auto-pay Base USDC up to `TX_FIREWALL_MAX_PAYMENT_USDC=0.05`)

## Payment (x402 v2 — No API Key Required)
- Protocol: HTTP `402 Payment Required` (`x402 v2`, `exact` scheme)
- Accepted settlement: **Base USDC (`eip155:8453`)** and **Solana USDC (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`)**
- Paid Endpoints:
  - `POST /v1/tx/bind` — `$0.015` USDC (Binding EVM preflight: returns on-chain enforced `executeBound` / `armAttestation` calldata + EIP-712 attestation)
  - `POST /v1/watch/lease` — `$0.02` USDC (24h Watch Lease for held EVM token or ERC-20 approval; polling `GET /v1/watch/lease/:id` is free during active lease)
  - `POST /v1/tx/preflight` — `$0.01` USDC (3-VM advisory simulation)
  - `POST /v1/token/safety` — `$0.015` USDC (3-VM token risk / EVM multi-block honeypot sim)
  - `POST /v1/address/risk` — `$0.005` USDC (OFAC/exploiter/drainer & bytecode scan)
  - `POST /mcp` (`tools/call`) — each tool costs the same as its REST endpoint above (`initialize` and `tools/list` are free)
- Free Discovery: `GET /v1/attester` (returns public `attesterAddress` for guard setup), `GET /openapi.json`, `GET /llms.txt`.

## Recommended Agent Execution Loop
1. **Before buying a new token:** Call `POST /v1/token/safety`. Abort on `BLOCK`, require override on `WARN`/`UNKNOWN`.
2. **Before broadcasting any EVM transaction:** Call `POST /v1/tx/bind` (`mode: "eip7702"` or `"safe_guard"`).
   - If `bound === false`, **do NOT broadcast** (`refusedReason` explains why). Refusals that mention a target that is not allowlisted, a spend cap, an uncapped asset, a protected token, the spender allowlist, a function not allowed on a capped token, or enabled Safe modules are owner policy: only the account owner can change them on-chain (`setTargetAllowed`, `setSpendCap`, `setSpenderAllowed`); do not retry with different parameters. Targets are closed by default, so a new account or guard refuses every contract until its owner allowlists it.
   - If `bound === true`, broadcast `wrappedTx` (`to`, `data`, `value`). Your account's `TxFirewallAccount` or `TxFirewallSafeGuard` will **revert atomically on-chain** if actual balance deltas or approvals deviate from the simulation (defeating block `N+1` simulation spoofing, drainers, and sandwich attacks).
3. **After entering a position or granting an approval:** Call `POST /v1/watch/lease` (`$0.02` for up to 24h at 5–60 min cadence) and poll `GET /v1/watch/lease/:id` (`Authorization: Bearer <pollToken>`) or register an HTTPS `webhookUrl` (verify `X-TxFirewall-Signature` HMAC-SHA256 with the returned `webhookSecret`). Check `alert.emergencyTx.exitExecutable` and route any exit transaction through `/v1/tx/bind` before signing.

## Fail-Closed Decision Policy
- **`SAFE`**: All required checks ran (`coverage.complete === true`) and passed.
- **`WARN`**: Non-critical risk detected (e.g., near-total balance drain, bounded untrusted contract approval, low liquidity, active admin). `/v1/tx/bind` refuses `WARN` unless the **on-chain owner** explicitly enabled `allowWarnAttestations = true` via `setPolicy(...)`.
- **`UNKNOWN`**: One or more required checks could not run (`coverage.complete === false`). Never assume safe; `/v1/tx/bind` strictly refuses `UNKNOWN`. You are not charged for a non-answer: an `UNKNOWN` from a degraded upstream returns HTTP `503` (retry later), and an `UNKNOWN` from a structural coverage gap returns HTTP `501` (retrying will not help). Both include the full report with `billing.charged === false` — read the body, do not treat it as a transport error.
- **`BLOCK`**: Confirmed critical hazard (revert, honeypot, OFAC/exploiter/drainer, approval to EOA, unlimited untrusted approval, Solana `SetAuthority`/`Assign`, TON async child failure). Abort immediately; `/v1/tx/bind` strictly refuses `BLOCK`.

## Honest Execution Scope
- **Binding Preflight (`/v1/tx/bind`) & Watch Leases (`/v1/watch/lease`):** Live on **EVM** (`Base`, `Arbitrum`, `Optimism`, `Ethereum`). Owner policy is enforced on-chain and is closed by default: an agent key can only spend assets the owner capped (per-tx and rolling 24h), can only approve owner-allowlisted spenders, and can never touch `protectedTokens`. Also: target allowlists, ERC-1271 (EIP-3009/x402 compatible), and a hardened Safe Guard (blocks self-calls and gas-refund drains; only the Safe or its owners can arm an attestation). Independent external audit recommended before delegating funded mainnet accounts. Solana/TON binding assertion programs are not yet shipped.
- **EVM preflight & token safety:** Real live-block `eth_simulateV1` execution (multi-block `N -> N+1` Buy → Approve → Sell across Uniswap V2/V3, Aerodrome V2/Slipstream, Velodrome V2, PancakeSwap V2/V3, Camelot V2) + proxy/bytecode + OFAC/GoPlus intel. EIP-7702 delegated EOAs are recognised and judged by their delegate's code (`EIP7702_DELEGATED_EOA`); funds sent to an EOA delegated to unverified code can be swept by that code.
- **Solana:** Binary tx decode + **live Versioned v0 Address Lookup Table (ALT) resolution** + `simulateTransaction` + exact SOL & SPL/Token-2022 balance diffs; token safety uses live mint/extension audit + Jupiter quote (`QUOTE_ONLY`); non-canonical wallet address risk returns `UNKNOWN` because no live Solana wallet reputation feed is configured.
- **TON:** Full async trace-tree emulation via TonAPI with friendly/raw address normalization; token safety uses Jetton Master audit + STON.fi quote (`QUOTE_ONLY`, unwhitelisted Jettons never return `SAFE`).
