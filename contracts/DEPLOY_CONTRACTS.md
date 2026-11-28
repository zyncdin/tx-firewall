# Deploying TxFirewall Contracts (Base Mainnet & Multi-Chain CREATE2)

Both contracts compile with `solc 0.8.28`, `evm_version = "cancun"`, `optimizer = true`, `optimizer_runs = 200` ([foundry.toml](foundry.toml)).

> **Security scope:** Treat initial mainnet deployment as **bounded-funds beta** (start with conservative `setSpendCap` limits) until an independent external audit is completed.

---

## 1. Deploy `TxFirewallAccount` (Shared EIP-7702 Singleton)

Uses Arachnid's deterministic CREATE2 factory (`0x4e59b44847b379578588920cA78FbF26c0B4956C`), so running the exact same command on **Base**, **Arbitrum**, **Optimism**, and **Ethereum** deploys `TxFirewallAccount` to the **identical address** on every chain — and permanently prevents anyone from calling `initialize()` on the singleton itself (`DEPLOYER == CREATE2_FACTORY`).

### Step A: Dry-Run (No ETH Spent — Prints Deterministic Address & Gas Estimate)
```bash
cd contracts
forge script script/Deploy.s.sol:DeployAccount --rpc-url https://mainnet.base.org
```

### Step B: Broadcast + Verify on Base Mainnet (~0.0001 ETH gas on Base)
Use a fresh deployer key funded with `~0.001 ETH` on Base (the deployer holds **zero** privileges over the deployed singleton or any delegated EOA).

**With Etherscan / BaseScan API v2 key (recommended):**
```bash
cd contracts
forge script script/Deploy.s.sol:DeployAccount \
  --rpc-url "$RPC_BASE" \
  --private-key "$DEPLOYER_PRIVATE_KEY" \
  --broadcast \
  --verify \
  --etherscan-api-key "$BASESCAN_API_KEY"
```

**Or verify permissionlessly with Sourcify (no API key needed):**
```bash
cd contracts
forge script script/Deploy.s.sol:DeployAccount \
  --rpc-url "$RPC_BASE" \
  --private-key "$DEPLOYER_PRIVATE_KEY" \
  --broadcast \
  --verify \
  --verifier sourcify
```

### Step C: Publish the Deployed Address on Railway (`https://zyncd.app`)
Add this variable in **Railway → Variables**:
```dotenv
TX_FIREWALL_ACCOUNT_ADDRESS=0x<DEPLOYED_ADDRESS_FROM_STEP_B>
```
Once Railway restarts:
- `GET https://zyncd.app/v1/attester` automatically advertises `contracts.eip7702DelegateAddress` to all agents.
- `/v1/address/risk` automatically recognizes EOAs delegated to your verified `TxFirewallAccount` singleton.

### Step D: Repeat on Arbitrum / Optimism / Ethereum (Optional)
Re-run Step B with `--rpc-url "$RPC_ARBITRUM"` / `"$RPC_OPTIMISM"` / `"$RPC_ETHEREUM"` — it deploys to the **exact same address** on every chain.

---

## 2. Deploy `TxFirewallSafeGuard` (Per-Safe Instance)

Each Safe gets its own `TxFirewallSafeGuard` bound immutably to `SAFE_ADDRESS`, controlled by an off-Safe cold `GUARD_OWNER` (defaults `TRUSTED_ATTESTER` to live `https://zyncd.app` attester `0x3655Db265a53467ab5693212e3EC5Bd7008e7163`):

```bash
cd contracts
SAFE_ADDRESS=0xYOUR_SAFE \
GUARD_OWNER=0xYOUR_COLD_OWNER \
forge script script/Deploy.s.sol:DeploySafeGuard \
  --rpc-url "$RPC_BASE" \
  --private-key "$DEPLOYER_PRIVATE_KEY" \
  --broadcast \
  --verify \
  --verifier sourcify
```

**Pre-install checklist for Safe owners:**
1. Confirm the Safe uses a standard `CompatibilityFallbackHandler` and has **no untrusted modules enabled** (`guard.safeHasModules() == false`).
2. Configure `setTargetAllowed`, `setSpendCap`, `setSpenderAllowed`, and `setProtectedTokens` from `GUARD_OWNER`.
3. Install the guard via a Safe transaction calling `safe.setGuard(deployedGuard)`.
