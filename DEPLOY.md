# Deploying TxFirewall on Railway (Hobby Plan)

This repository includes ready-to-deploy Railway config-as-code ([Dockerfile](Dockerfile), [.dockerignore](.dockerignore), [railway.toml](railway.toml)) and a post-deploy smoke/payment verifier ([scripts/verify-deploy.ts](scripts/verify-deploy.ts)).

---

## 1. Prerequisites (Generate Production Attester Key)

Generate a **dedicated hot signing key** for `ATTESTER_PRIVATE_KEY` (keep **0 funds** on this key — it only signs EIP-712 attestations):

```bash
bun -e 'import { generatePrivateKey, privateKeyToAccount } from "viem/accounts"; const pk = generatePrivateKey(); console.log("ATTESTER_PRIVATE_KEY=" + pk); console.log("ATTESTER_ADDRESS=" + privateKeyToAccount(pk).address);'
```

Prepare:
- **`BASE_PAYTO_ADDRESS`**: Your Base wallet address that will receive USDC settlements.
- **`SOLANA_PAYTO_ADDRESS`** *(optional)*: Your Solana wallet address if you also want to accept Solana USDC.
- **Dedicated RPC URLs** *(strongly recommended over free public RPCs)*: Alchemy / QuickNode / Helius (free tiers work initially).

---

## 2. Create Service & Persistent Volume on Railway

1. Push `D:\tx-firewall` to a GitHub repository (private or public).
2. In **Railway Dashboard** → **New Project** → **Deploy from GitHub repo** → select `tx-firewall`.
   - Railway automatically detects [railway.toml](railway.toml) and builds [Dockerfile](Dockerfile) with `numReplicas = 1`, `overlapSeconds = 0`, `drainingSeconds = 10`, and healthcheck `/health`.
3. **Attach a Persistent Volume** *(required so Watch Leases SQLite survives redeploys)*:
   - Open the service → **Volumes** → **Add Volume**.
   - **Mount Path:** `/data`
   - Size: `1 GB` (plenty for thousands of Watch Leases).
4. **Configure Networking / Domain:**
   - Service → **Settings** → **Networking** → **Generate Domain** (gives `https://<name>.up.railway.app`) OR attach your custom domain (e.g. `api.yourdomain.com`).
   - Target Port: leave default (Railway injects `PORT` and `src/index.ts` binds `0.0.0.0:$PORT`).

---

## 3. Environment Variables (Railway → Variables → Raw Editor)

Paste and fill in your real values:

```dotenv
# Public HTTPS URL (NO trailing slash — used in /openapi.json, /llms.txt, /.well-known/x402.json, watch pollUrls)
PUBLIC_BASE_URL=https://YOUR-DOMAIN.up.railway.app
# Contact email published in /openapi.json (info.contact.email) for x402 directory ownership verification
CONTACT_EMAIL=contact@zyncd.app

# x402 v2 Monetization
# Verified live permissionless x402 v2 facilitator supporting Base USDC (eip155:8453),
# Solana USDC, and Bazaar discovery with zero API key required.
# (Note: api.cdp.coinbase.com returns HTTP 401 without CDP JWT credentials.)
X402_ENABLED=true
FACILITATOR_URL=https://facilitator.payai.network
BASE_PAYTO_ADDRESS=0xYOUR_BASE_USDC_WALLET
SOLANA_PAYTO_ADDRESS=

# Pricing
PRICE_TX_PREFLIGHT=$0.01
PRICE_TX_BIND=$0.015
PRICE_TOKEN_SAFETY=$0.015
PRICE_ADDRESS_RISK=$0.005
PRICE_WATCH_LEASE=$0.02
PRICE_MCP_CALL=$0.015

# Dedicated zero-balance EIP-712 attester key
ATTESTER_PRIVATE_KEY=0xYOUR_GENERATED_64_HEX_KEY

# Persistent SQLite Volume (matches /data mount path)
WATCH_DB_PATH=/data/watch-leases.sqlite
WATCH_POLL_INTERVAL_MS=60000

# Rate Limiting behind Railway's reverse proxy
RATE_LIMIT_FREE_RPM=60
RATE_LIMIT_PAID_RPM=120
TRUST_PROXY=true
TRUSTED_PROXY_HOPS=1
# If you ALSO put Cloudflare orange-cloud proxy in front of Railway, set:
# CLIENT_IP_HEADER=cf-connecting-ip

# Dedicated RPCs (replace with your Alchemy / QuickNode / Helius keys for 99.9% uptime)
RPC_BASE=https://base-rpc.publicnode.com
RPC_ARBITRUM=https://arbitrum-one-rpc.publicnode.com
RPC_OPTIMISM=https://optimism-rpc.publicnode.com
RPC_ETHEREUM=https://ethereum-rpc.publicnode.com
RPC_SOLANA=https://api.mainnet-beta.solana.com

# Optional API keys (raise upstream rate limits)
GOPLUS_APP_KEY=
GOPLUS_APP_SECRET=
TONAPI_KEY=
```

> **Note on Railway Volume permissions:** Our [Dockerfile](Dockerfile) runs as the container's default user with `/data` pre-created so Railway's root-owned volume mount at `/data` is immediately writable by `bun:sqlite` without `SQLITE_READONLY` errors.

---

## 4. Verify Live Deployment & Real x402 Payment

Once Railway shows **Active** (green `/health`):

### A. Smoke + Paywall + Config Verification (Free)
```bash
bun scripts/verify-deploy.ts https://YOUR-DOMAIN.up.railway.app
```

Checks:
- `/health`, `/`, `/openapi.json`, `/llms.txt`, `/.well-known/x402.json` return `200` and contain your real `PUBLIC_BASE_URL` (no `localhost` leak).
- `/v1/attester` returns your production `ATTESTER_PRIVATE_KEY` address with `ephemeralDevKey: false`.
- `/mcp` allows free `tools/list` (`200`), blocks JSON-RPC batch arrays (`400`), and gates `tools/call` behind `402`.
- `/v1/address/risk`, `/v1/tx/preflight`, `/v1/tx/bind`, and `/v1/watch/lease` return `402` + `PAYMENT-REQUIRED`.

### B. Real `$0.005` Base USDC x402 Settlement Test
Use a small test wallet funded with `>= $0.05` USDC on Base (no ETH needed — EIP-3009 is gasless for the payer!):

```bash
VERIFY_WALLET_PRIVATE_KEY=0xYOUR_SMALL_TEST_WALLET_KEY \
  bun scripts/verify-deploy.ts https://YOUR-DOMAIN.up.railway.app --pay
```

This negotiates the real HTTP `402` challenge, signs an EIP-3009 Base USDC transfer via `@x402/evm`, settles through Coinbase's x402 facilitator, and confirms `HTTP 200` + `PAYMENT-RESPONSE` settlement header.

---

## 5. Why `FACILITATOR_URL=https://facilitator.payai.network`
- Verified live (`HTTP 200 /supported`): supports `x402Version: 2`, `exact` on **Base mainnet (`eip155:8453`)**, **Solana mainnet (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`)**, and the **`bazaar`** discovery extension with zero auth setup.
- Coinbase's `https://api.cdp.coinbase.com/platform/v2/x402` currently returns `HTTP 401 Unauthorized` without CDP API JWT credentials, which would fail `syncFacilitatorOnStart` on Railway boot. Use PayAI unless you wire CDP JWT auth into `HTTPFacilitatorClient`.
