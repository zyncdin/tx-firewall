# TxFirewall v2 — Binding EVM Preflight, Watch Leases & Fail-Closed 3-VM Security API (`x402 v2` + MCP)

Instead of only selling advisory verdicts, **TxFirewall v2** enforces simulated EVM transaction outcomes **atomically on-chain** via owner-installed guard modules (**EIP-7702 `TxFirewallAccount`** & **`TxFirewallSafeGuard`**), monitors held positions continuously with **24h Watch Leases** that return ready-to-sign emergency exit/revoke transactions, and ships a fail-closed 3-VM (**EVM + Solana SVM + TON TVM**) pre-sign security API payable via **x402 v2 USDC**.

---

## Core Defensible Primitives

### 1. Binding Preflight (`POST /v1/tx/bind` — `$0.015` USDC)
Simulates an unsigned EVM transaction (`Base`, `Arbitrum`, `Optimism`, `Ethereum`), verifies on-chain guard installation and owner policy, derives exact **post-conditions** (`receive >= X`, `lose <= Y`, `maxAllowance` capped, `deadline` + `maxBlock`), signs a fresh **EIP-712 attestation**, and returns ready-to-sign wrapped calldata:
- **EIP-7702 / Smart Account ([TxFirewallAccount.sol](contracts/src/TxFirewallAccount.sol))**:
  - **On-chain owner policy for session keys, closed by default** (enforced by the contract whatever the attester signs):
    - **Spend caps are mandatory for outflows.** A session key can only decrease the balance of an asset the owner capped with `setSpendCap(token, perTxCap, dailyCap)` (`address(0)` = native ETH). Uncapped assets cannot leave unless the owner explicitly opts out with `setAllowUncappedOutflows(true)`.
    - **Rolling 24h cap.** Spending is tracked in hourly buckets, so no 24-hour span can exceed `dailyCap` (no 2x burst across a window boundary).
    - **Spender allowlist.** A session key can only grant an allowance / operator right (`approve`, `increaseAllowance`, `setApprovalForAll`, Permit2 `approve`, ERC-777 `authorizeOperator`) to a spender the owner allowlisted with `setSpenderAllowed`. Revocations are always allowed. This closes the route where an approval sidestepped spend caps and `protectedTokens`.
    - **Only standard functions on policy tokens.** On a capped or protected token a session key may call only the standard ERC-20 functions (`transfer`, `transferFrom`, `approve`, `increaseAllowance`, `decreaseAllowance`). Any other function — a token's own non-standard approval, operator or admin call — is denied unless the owner allows that selector with `setTokenFunctionAllowed(token, selector, true)` (e.g. WETH `deposit()` / `withdraw(uint256)`).
    - **Targets are closed by default.** A session key can only call contracts the owner allowlisted with `setTargetAllowed(target, true)`; the owner can turn this off with `setPolicy(false, ...)`. This matters most for assets the contract cannot measure by balance — ERC-1155 tokens and LP / vault positions whose proceeds can be sent to a third party: they are only reachable through contracts the owner chose.
    - Strictly non-overridable `protectedTokens[]` (balance can never decrease, whatever the attestation says) and owner-controlled `allowWarnAttestations` (agents can never unilaterally pass `allowWarn: true`).
    - **Removing a cap does not loosen anything.** A token that was ever capped stays a policy token (standard functions only); with its cap set back to zero it is simply unspendable.
    - **Two-step owner rotation** (`transferOwnership` → `acceptOwnership`).
    - `/v1/tx/bind` reads the same policy and refuses up front with a specific `refusedReason` (target not allowlisted, uncapped asset, over a cap, protected token, spender not allowlisted) instead of letting the transaction revert on-chain.
  - **ERC-1271 `isValidSignature` + ERC-721 / ERC-1155 receivers**: keeps EIP-7702 delegated EOAs compatible with Base USDC EIP-3009 (`transferWithAuthorization` / x402 payments) and Permit. The root EOA key signs the raw hash as before; a separate `owner` key must sign the account-bound `replaySafeHash(hash)`, so its signature cannot be replayed on another account with the same owner. Session keys never validate.
  - Refuses binding for plain EOAs or contracts without a matching `trustedAttester()`.

  **Minimum owner setup before handing an agent a session key:**
  ```solidity
  account.setTargetAllowed(USDC, true);             // contracts the agent may call at all (closed by default)
  account.setTargetAllowed(UNISWAP_ROUTER, true);
  account.setSpendCap(USDC, 100e6, 500e6);          // agent may spend at most 100 USDC per tx, 500 per rolling 24h
  account.setSpendCap(address(0), 0.05 ether, 0.2 ether); // same for native ETH (omit to forbid ETH outflows)
  account.setSpenderAllowed(UNISWAP_ROUTER, true);  // the only contracts the agent may approve
  account.setProtectedTokens([...]);                // tokens the agent may never decrease
  ```
- **Safe v1.3/v1.4 Guard ([TxFirewallSafeGuard.sol](contracts/src/TxFirewallSafeGuard.sol))**:
  - Implements Safe's ERC-165 Guard interface (`0xe6d7a83a`), blocks `delegatecall`, blocks Safe self-calls (`setGuard`, `enableModule`, `addOwner`) & guard-calls unless pre-authorized one-time by the off-Safe cold `owner`, forbids Safe gas-refund drains (`gasPrice == 0 && gasToken == 0 && refundReceiver == 0`), and enforces **all** `BalanceRule[]` + `ApprovalRule[]` + owner spend caps across `checkTransaction → checkAfterExecution` (even when the inner call reverts!).
  - Same closed-by-default owner policy as the account: allowlisted targets only, outflows only for capped assets, rolling 24h caps, protected tokens that can never decrease, and approvals only to allowlisted spenders (`setTargetAllowed` / `setTargetsAllowed`, `setSpendCap`, `setProtectedTokens`, `setSpenderAllowed`, `setAllowUncappedOutflows` on the guard, called by the guard `owner`).
  - **Reentrancy-locked.** `Safe.execTransaction` has no reentrancy guard, so a contract called by the Safe could start a second, nested Safe transaction. The guard refuses any nested `checkTransaction` or `armAttestation` while a transaction is being checked (`Reentrancy()`), so the outer transaction's post-conditions and spend caps always run.
  - **Guard administration:** two-step owner rotation (`transferOwnership` → `acceptOwnership`); a one-time admin-call authorization expires after one hour and can be withdrawn with `cancelAdminCall()`; every setter emits an event.
  - `armAttestation` can only be called by the Safe, a Safe owner, or the guard owner, so an outsider holding a valid attestation cannot burn the nonce or overwrite a pending attestation.
  - **Modules.** Safe modules execute without consulting any guard (Safe v1.3/v1.4 design), so a module can move funds outside every limit above. Enabling a module is a Safe self-call, which this guard blocks. If the Safe already has a module, the guard reverts every transaction (`ModulesEnabledOnSafe`) and `/v1/tx/bind` refuses to sign, until the module is removed or the guard owner explicitly accepts it with `setAllowModules(true)`.
  - Same "standard functions only" rule on capped tokens as the account (`setTokenFunctionAllowed` to add a selector).
- **Security notice & scope:** Binding preflight is **EVM-only** (`Base`, `Arbitrum`, `Optimism`, `Ethereum`). **Do not delegate high-value mainnet wallets to `TxFirewallAccount` / `TxFirewallSafeGuard` prior to an independent external smart-contract audit.**

### 2. Continuous Watch Leases (`POST /v1/watch/lease` — `$0.02` USDC / up to 24h)
Solves post-trade "time-bomb" rug risk (proxy upgrades, tax flips, LP pulls, or compromised spenders after entry):
- Bounded pricing: `$0.02` covers **1–24 hours** at **5–60 minute** cadence (max 288 checks per lease).
- **`kind: "token"`**: Monitors proxy upgrades, owner transfers, sellability/honeypot regressions, sell tax spikes (`>= +500 bps` or `>= 15%`), and LP pulls (`>= 30%`). Pre-simulates emergency exits, detects actual Uniswap V3 pool fee tiers, sets a slippage-bounded `amountOutMinimum` (10% emergency floor), and refuses to emit unexecutable swap calldata (`exitExecutable: false`) if `canSell === false`.
- **`kind: "approval"`**: Monitors approved spender proxy/code changes and new threat-intel flags while allowance `> 0`; pre-simulates `approve(spender, 0)` revocation calldata.
- **HMAC-SHA256 signed webhooks & free polling:** Every webhook push is signed with `X-TxFirewall-Signature: t=<ts>,v1=<hmac>` using the lease's one-time `webhookSecret` (and SSRF-filtered). Polling `GET /v1/watch/lease/:id` is free during the active lease. The poll token is accepted **only** as `Authorization: Bearer <pollToken>` (never in the URL, where it would end up in logs).
- **Liquidity pulls are measured on-chain for a pinned pool.** The lease records the pool it started with and re-reads that pool's quote-token reserve from the chain on every check, so a change in which pool an indexer ranks "best" can neither hide a real pull nor raise a false one. The poller always serves the longest-waiting leases first.

---

## 3-VM Advisory & Intelligence Matrix

| VM | `POST /v1/tx/preflight` (`$0.01`) | `POST /v1/token/safety` (`$0.015`) | `POST /v1/address/risk` (`$0.005`) |
| :--- | :--- | :--- | :--- |
| **EVM** (`Base`, `Arb`, `OP`, `ETH`) | Live `eth_simulateV1(traceTransfers)` + `debug_traceCall` + OP Stack L1 fee + strict untrusted approval rules (EOA approvals → `BLOCK`, untrusted contracts → `WARN`) + OFAC/GoPlus intel | Strict ERC-20 check + live multi-block (`N → N+1`) Buy → Approve → Sell via `eth_simulateV1` (Uniswap V2/V3, Aerodrome V2/Slipstream, Velodrome V2, PancakeSwap V2/V3, Camelot V2) + proxy/bytecode scan | Local OFAC/Lazarus/Tornado/drainer registry + live GoPlus address security + EIP-1967/1167 proxy & bytecode scan + **EIP-7702 awareness** (a delegated EOA is classified `EIP7702_DELEGATED_EOA` and judged by its delegate's code and reputation; preflight does the same for a delegated sender or target) |
| **Solana** (`SVM`) | Binary `@solana/web3.js` instruction decode (`SetAuthority`, `Assign`, `Approve`, `CloseAccount`) + **live Versioned v0 Address Lookup Table (ALT) resolution** + `simulateTransaction` + exact pre/post **SOL + SPL/Token-2022 balance diffs** | Live SPL / Token-2022 mint & extension audit (`mintAuthority`, `freezeAuthority`, `permanentDelegate`, `transferHook`, `transferFeeConfig`) + Jupiter quote (`QUOTE_ONLY`) | Account classification (honestly returns `UNKNOWN` for arbitrary non-canonical wallets until a live Solana address threat feed is added) |
| **TON** (`TVM`) | Full async TVM trace-tree emulation via TonAPI `/v2/traces/emulate` + `/v2/events/emulate` with `@ton/core` friendly/raw address normalization + summed compute gas & node counts | TonAPI Jetton Master audit + STON.fi pool quote (`QUOTE_ONLY`; unwhitelisted Jettons never emit `SAFE`) | TonAPI account state, interfaces, code hash, and scam reputation |

> **Fail-Closed Guarantee:** `SAFE` is only emitted when `coverage.complete === true` and no medium/high/critical flags fire. `POST /v1/tx/bind` refuses to sign any `BLOCK`, `UNKNOWN`, or reverting transaction, refuses `WARN` unless the on-chain owner enabled it, and refuses anything outside the owner's spend caps / spender allowlist.
>
> **Drain heuristics are not the control.** `NEAR_TOTAL_ERC20_DRAIN` / `NEAR_TOTAL_NATIVE_DRAIN` flag a unilateral transfer of >= 80% of a balance, but a drain can be split into smaller transfers. What actually bounds an agent is the owner's on-chain spend caps.

---

## Payment Gate, MCP & Rate Limiting
- **x402 v2 (`@x402/hono`)** protects `POST /v1/tx/preflight`, `POST /v1/tx/bind`, `POST /v1/watch/lease`, `POST /v1/token/safety`, `POST /v1/address/risk`, and `POST /mcp` (`tools/call`). JSON-RPC batch arrays on `/mcp` are rejected (`400`) so each charge settles strictly per tool invocation. **Callers are not charged for non-answers:** an `UNKNOWN` caused by a degraded upstream returns HTTP `503`, and an `UNKNOWN` caused by a structural coverage gap (e.g. reputation of an arbitrary Solana wallet, or a non-whitelisted TON Jetton) returns HTTP `501`. Both carry the full report plus `billing: { charged: false, ... }`, and x402 does not settle them — over REST and over `/mcp`.
- The stdio MCP CLI (`src/mcp/stdio.ts`) is a thin remote HTTP/x402 client pointing at `TX_FIREWALL_URL` with native Base USDC auto-payment via `TX_FIREWALL_WALLET_PRIVATE_KEY` (`@x402/core` + `@x402/evm`). The wallet only ever signs Base USDC `exact` payments at or below `TX_FIREWALL_MAX_PAYMENT_USDC` (default `0.05`), and only over HTTPS (or localhost); any other challenge is refused.
- Built-in sliding-window rate limiting keys on the **real socket IP** by default (`TRUST_PROXY=false`, immune to spoofed `X-Forwarded-For` rotation) and scrubs upstream RPC URLs/API keys from all error messages. **Behind a reverse proxy or CDN you must set `TRUST_PROXY=true`** (otherwise every client shares one bucket; the server logs a warning when it detects this). The client IP is then read from `X-Forwarded-For` counting `TRUSTED_PROXY_HOPS` entries from the right, or from `CLIENT_IP_HEADER` (e.g. `cf-connecting-ip`, `fly-client-ip`) if your edge sets one.
- Watch-lease webhooks never follow redirects.
- **Facilitators and directory listing.** `FACILITATOR_URL` verifies and settles payments. A route appears in a facilitator's directory only after a payment for it settles through that facilitator. To be listed in the **Coinbase x402 Bazaar** (the directory agents search via CDP APIs and the Bazaar MCP server), set `CDP_API_KEY_ID` and `CDP_API_KEY_SECRET`: the authenticated Coinbase facilitator then settles payments and `FACILITATOR_URL` becomes the fallback. Check a route with `curl -X POST https://api.cdp.coinbase.com/platform/v2/x402/validate -H 'Content-Type: application/json' -d '{"resource":"https://<host>/v1/address/risk","method":"POST"}'`.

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
bun run test:live       # Live mainnet EVM / Solana / TON + adversarial + billing (x402 settlement) tests
bun run test:corpus     # Labelled honeypot corpus on a local Anvil fork of Base (needs anvil + network)
bun run test:fork       # Real Safe 1.4.1 + 1.3.0, real EIP-7702 delegation and a real x402 payment on a local Base fork
```

### Real-contract end-to-end tests
`test/fork-e2e.live.test.ts` runs against a **local fork** of Base, using the real deployed contracts rather than mocks:
- **Safe v1.4.1 and v1.3.0** — creates a Safe through the official proxy factory, installs `TxFirewallSafeGuard` with a real Safe transaction, then checks default-closed targets, a bound capped transfer, the refund-parameter drain, guard removal, module enabling, outsider arming and the module check against the real Safe.
- **Nested Safe transaction (both versions)** — a contract that is a Safe owner and holds a prior USDC allowance drains the Safe mid-transaction and tries to arm and run a nested Safe transaction to reset the guard. Both reentrant calls fail with `Reentrancy()`, the outer post-condition fires, and the Safe keeps its funds.
- **EIP-7702** — delegates an EOA to `TxFirewallAccount` with a real type-4 transaction, runs an agent transfer under the owner's cap, and settles a real USDC EIP-3009 transfer signed by the EOA's root key (and shows the agent key cannot).
- **x402** — the x402 library's own client and facilitator settle real USDC for an API call through the same pay-and-retry code the stdio MCP client uses; also checks the payment ceiling and that a non-answer is not settled.

These prove behaviour against real contract code on forked state. They are not a substitute for a mainnet deployment test or an audit.

### Accuracy notes
- **EVM token safety runs both halves of the round trip on one pinned block**, so a trade landing between them cannot turn into a false "cannot sell".
- **The pool that was tested matters.** The simulator tries the token's indexed pools largest-first before any generic fallback route. If it can only trade a pool that is not representative of where the token really trades (a non-indexed fallback route, or an indexed pool with under 20% of the main pool's liquidity and under $25k), a clean result is reported as `UNKNOWN` with `MAIN_POOL_NOT_SIMULATED`, not `SAFE` — a trap keyed to the main pool would not show up in a side pool. A trap found in any pool is still a `BLOCK`.
- **Solana preflight reads ownership and delegation from account state** before and after simulation, so a wallet reassignment, token-account authority change or new delegate is caught even when it is done through a nested program call. Token-2022 `defaultAccountState: frozen` and paused / pausable mints are flagged.
- **TON preflight does not treat a first payment to a new wallet as a failure.** A non-bounceable transfer to an address with no contract yet is reported as `SAFE` with a low-severity `TON_TRANSFER_TO_UNINITIALIZED_ACCOUNT` note; the bounceable variant, which really does bounce, stays a `BLOCK`.
- **Sanctions data.** `src/services/ofacSdn.generated.ts` holds the complete OFAC SDN digital-currency address list and is refreshed with `bun scripts/update-ofac-list.ts` (CI fails weekly if it is stale). Tornado Cash contracts are listed as a mixer, not as sanctioned: OFAC delisted them in March 2025.
- **MCP tools cost the same as their REST endpoints.**

### Honeypot corpus
`test/honeypot-corpus.live.test.ts` deploys a set of ERC-20s with known behaviour (`contracts/test/HoneypotCorpus.sol`) on a **local fork** of Base, seeds a real Uniswap V2 pool for each through the real router, and runs the production token-safety engine against them. Six are traps (sell blocked, buyer blacklisted on purchase, 90% sell tax, 100% buy tax, sell only works in the buy block, sell limit far below any real position), one is an honest control, and one is honest but taxed (5% each way). The test fails unless every trap is `BLOCK`ed with the right flag, the control is not flagged, and the taxed token is reported as taxed (`WARN`) rather than blocked. A second test covers the decoy-pool case: a trap keyed to a main pool the simulator cannot trade, with a clean side pool — the engine must answer `UNKNOWN`, not `SAFE`. It is a regression gate for the mechanisms it covers, not a measurement against live scam tokens.
