import {
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  hashTypedData,
  keccak256,
  parseAbi,
  type Hex,
} from "viem";
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";
import { APP_CONFIG, EVM_CHAINS, type EvmChain } from "../config.ts";
import { runEvmTxPreflight } from "../engines/evm/preflight.ts";
import { ethCallRaw, evmRpcCall } from "../engines/evm/rpc.ts";
import type {
  SerializedApprovalRule,
  SerializedBalanceRule,
  SerializedNftApprovalRule,
  SerializedPostConditions,
  TxBindRequest,
  TxBindResponse,
} from "../types.ts";

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000" as `0x${string}`;

export const POST_CONDITIONS_TUPLE_PARAM = {
  type: "tuple",
  name: "pc",
  components: [
    { name: "deadline", type: "uint64" },
    { name: "maxBlock", type: "uint64" },
    { name: "nonce", type: "uint256" },
    {
      name: "balances",
      type: "tuple[]",
      components: [
        { name: "token", type: "address" },
        { name: "minDelta", type: "int256" },
      ],
    },
    {
      name: "approvals",
      type: "tuple[]",
      components: [
        { name: "token", type: "address" },
        { name: "spender", type: "address" },
        { name: "maxAllowance", type: "uint256" },
      ],
    },
    {
      name: "nftApprovals",
      type: "tuple[]",
      components: [
        { name: "collection", type: "address" },
        { name: "operator", type: "address" },
        { name: "mustBeRevoked", type: "bool" },
      ],
    },
  ],
} as const;

export const TX_FIREWALL_ACCOUNT_ABI = [
  {
    type: "function",
    name: "nonce",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "trustedAttester",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "address" }],
  },
  {
    type: "function",
    name: "hashPostConditions",
    stateMutability: "pure",
    inputs: [POST_CONDITIONS_TUPLE_PARAM],
    outputs: [{ name: "", type: "bytes32" }],
  },
  {
    type: "function",
    name: "computeAttestationDigest",
    stateMutability: "view",
    inputs: [
      { name: "target", type: "address" },
      { name: "value", type: "uint256" },
      { name: "data", type: "bytes" },
      POST_CONDITIONS_TUPLE_PARAM,
    ],
    outputs: [{ name: "", type: "bytes32" }],
  },
  {
    type: "function",
    name: "executeBound",
    stateMutability: "payable",
    inputs: [
      { name: "target", type: "address" },
      { name: "value", type: "uint256" },
      { name: "data", type: "bytes" },
      POST_CONDITIONS_TUPLE_PARAM,
      { name: "attesterSig", type: "bytes" },
    ],
    outputs: [{ name: "result", type: "bytes" }],
  },
  {
    type: "function",
    name: "executeWithPostConditions",
    stateMutability: "payable",
    inputs: [
      { name: "target", type: "address" },
      { name: "value", type: "uint256" },
      { name: "data", type: "bytes" },
      POST_CONDITIONS_TUPLE_PARAM,
    ],
    outputs: [{ name: "result", type: "bytes" }],
  },
] as const;

export const TX_FIREWALL_SAFE_GUARD_ABI = [
  {
    type: "function",
    name: "attestNonce",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "armAttestation",
    stateMutability: "nonpayable",
    inputs: [
      { name: "to", type: "address" },
      { name: "value", type: "uint256" },
      { name: "dataHash", type: "bytes32" },
      { name: "operation", type: "uint8" },
      { name: "deadline", type: "uint64" },
      { name: "minEthDelta", type: "int256" },
      { name: "watchedToken", type: "address" },
      { name: "minTokenDelta", type: "int256" },
      { name: "sig", type: "bytes" },
    ],
    outputs: [],
  },
] as const;

const EXECUTION_ATTESTATION_TYPES = {
  ExecutionAttestation: [
    { name: "account", type: "address" },
    { name: "target", type: "address" },
    { name: "value", type: "uint256" },
    { name: "dataHash", type: "bytes32" },
    { name: "postConditionsHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint64" },
    { name: "maxBlock", type: "uint64" },
  ],
} as const;

const SAFE_ATTESTATION_TYPES = {
  SafeAttestation: [
    { name: "safe", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "dataHash", type: "bytes32" },
    { name: "operation", type: "uint8" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint64" },
    { name: "minEthDelta", type: "int256" },
    { name: "watchedToken", type: "address" },
    { name: "minTokenDelta", type: "int256" },
  ],
} as const;

const REVOKE_DECODE_ABI = parseAbi([
  "function approve(address spender, uint256 amount)",
  "function setApprovalForAll(address operator, bool approved)",
]);

export interface OnChainPostConditions {
  deadline: bigint;
  maxBlock: bigint;
  nonce: bigint;
  balances: Array<{ token: `0x${string}`; minDelta: bigint }>;
  approvals: Array<{ token: `0x${string}`; spender: `0x${string}`; maxAllowance: bigint }>;
  nftApprovals: Array<{ collection: `0x${string}`; operator: `0x${string}`; mustBeRevoked: boolean }>;
}

let cachedDevAttester: PrivateKeyAccount | null = null;

export function resolveAttester(overridePrivateKey?: Hex): {
  account: PrivateKeyAccount;
  ephemeralDevKey: boolean;
} {
  const key = (overridePrivateKey ?? process.env.ATTESTER_PRIVATE_KEY ?? APP_CONFIG.attesterPrivateKey ?? "").trim();
  if (key) {
    if (!/^0x[0-9a-fA-F]{64}$/.test(key)) {
      throw new Error("Invalid ATTESTER_PRIVATE_KEY format (expected 0x + 64 hex characters)");
    }
    return { account: privateKeyToAccount(key as Hex), ephemeralDevKey: false };
  }

  if (APP_CONFIG.x402Enabled) {
    throw new Error("ATTESTER_PRIVATE_KEY must be configured when X402_ENABLED=true");
  }

  if (!cachedDevAttester) {
    cachedDevAttester = privateKeyToAccount(generatePrivateKey());
  }
  return { account: cachedDevAttester, ephemeralDevKey: true };
}

export function getAttesterInfo(overridePrivateKey?: Hex) {
  const { account, ephemeralDevKey } = resolveAttester(overridePrivateKey);
  return {
    attesterAddress: account.address,
    ephemeralDevKey,
    supportedModes: ["eip7702", "safe_guard"] as const,
    supportedChains: ["base", "arbitrum", "optimism", "ethereum"] as const,
    eip712: {
      eip7702: { name: "TxFirewallAccount", version: "1" },
      safeGuard: { name: "TxFirewallSafeGuard", version: "1" },
    },
    contracts: {
      eip7702Delegate: "contracts/src/TxFirewallAccount.sol",
      safeGuard: "contracts/src/TxFirewallSafeGuard.sol",
    },
  };
}

export function hashPostConditions(pc: OnChainPostConditions): Hex {
  return keccak256(encodeAbiParameters([POST_CONDITIONS_TUPLE_PARAM], [pc]));
}

async function readOnChainNonce(
  chain: EvmChain,
  contractAddr: `0x${string}`,
  fnName: "nonce" | "attestNonce",
  rpcUrlOverride?: string
): Promise<bigint> {
  const data =
    fnName === "nonce"
      ? encodeFunctionData({ abi: TX_FIREWALL_ACCOUNT_ABI, functionName: "nonce" })
      : encodeFunctionData({ abi: TX_FIREWALL_SAFE_GUARD_ABI, functionName: "attestNonce" });

  const raw = await ethCallRaw(chain, contractAddr, data, rpcUrlOverride);
  if (!raw || raw === "0x" || raw.length < 66) return 0n;
  try {
    return BigInt(raw.slice(0, 66));
  } catch {
    return 0n;
  }
}

export interface TxBindInternalOptions {
  /** Strictly internal (never passed via untrusted HTTP input): override RPC for local Anvil integration tests */
  rpcUrlOverride?: string;
  chainIdOverride?: number;
  attesterPrivateKey?: Hex;
  skipExternalThreatIntel?: boolean;
  nowUnixSec?: number;
}

export async function executeTxBind(
  req: TxBindRequest,
  internalOpts?: TxBindInternalOptions
): Promise<TxBindResponse> {
  const cfg = EVM_CHAINS[req.chain];
  const fromAddr = getAddress(req.from);
  const toAddr = getAddress(req.to);
  const valueWei = BigInt(req.value || "0");
  const dataHex = (req.data || "0x") as Hex;

  // Determine actual chainId (reads eth_chainId when using custom local Anvil override)
  let chainId = internalOpts?.chainIdOverride ?? cfg.chainId;
  if (internalOpts?.rpcUrlOverride && !internalOpts.chainIdOverride) {
    try {
      const cidRes = await evmRpcCall<Hex>(req.chain, "eth_chainId", [], APP_CONFIG.simTimeoutMs, internalOpts.rpcUrlOverride);
      chainId = Number(BigInt(cidRes.result));
    } catch {
      chainId = cfg.chainId;
    }
  }

  // 1. Run full live fail-closed preflight simulation
  const preflight = await runEvmTxPreflight(
    {
      chain: req.chain,
      from: fromAddr,
      to: toAddr,
      data: dataHex,
      value: valueWei.toString(),
      gas: req.gas,
    },
    {
      rpcUrlOverride: internalOpts?.rpcUrlOverride,
      skipExternalThreatIntel: internalOpts?.skipExternalThreatIntel,
    }
  );

  // 2. Fail closed: NEVER attest or wrap reverting, BLOCK, UNKNOWN, or disallowed WARN transactions
  if (!preflight.simulation.succeeded) {
    return {
      bound: false,
      refusedReason: `Simulation reverted (${preflight.simulation.revertReason ?? "unknown reason"}); refusing to issue binding attestation.`,
      mode: req.mode,
      chain: req.chain,
      chainId,
      verdict: preflight.verdict,
      preflight,
      postConditions: null,
      attestation: null,
      wrappedTx: null,
    };
  }

  if (preflight.verdict === "BLOCK") {
    const topFlags = preflight.riskFlags
      .filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
      .map((f) => f.code)
      .join(", ");
    return {
      bound: false,
      refusedReason: `Verdict is BLOCK (${topFlags || "critical risk"}); refusing to issue binding attestation.`,
      mode: req.mode,
      chain: req.chain,
      chainId,
      verdict: preflight.verdict,
      preflight,
      postConditions: null,
      attestation: null,
      wrappedTx: null,
    };
  }

  if (preflight.verdict === "UNKNOWN") {
    return {
      bound: false,
      refusedReason: `Verdict is UNKNOWN (incomplete security coverage); fail-closed policy refuses to sign.`,
      mode: req.mode,
      chain: req.chain,
      chainId,
      verdict: preflight.verdict,
      preflight,
      postConditions: null,
      attestation: null,
      wrappedTx: null,
    };
  }

  if (preflight.verdict === "WARN" && !req.allowWarn) {
    return {
      bound: false,
      refusedReason: `Verdict is WARN and allowWarn=false; inspect riskFlags or pass allowWarn=true to enforce post-conditions anyway.`,
      mode: req.mode,
      chain: req.chain,
      chainId,
      verdict: preflight.verdict,
      preflight,
      postConditions: null,
      attestation: null,
      wrappedTx: null,
    };
  }

  // 3. Derive strict on-chain PostConditions from simulated deltas + approvals + protectedTokens
  const nowSec = internalOpts?.nowUnixSec ?? Math.floor(Date.now() / 1000);
  const deadline = BigInt(nowSec + req.ttlSeconds);
  const drift = req.maxBlockDrift ?? (req.chain === "ethereum" ? 5 : 15);
  const simBlock = preflight.simulation.blockNumber ?? 0;
  const maxBlock = drift === 0 || simBlock === 0 ? 0n : BigInt(simBlock + drift);

  const verifyingContract = req.mode === "safe_guard" ? getAddress(req.guardAddress!) : fromAddr;
  const nonce =
    req.nonce !== undefined
      ? BigInt(req.nonce)
      : await readOnChainNonce(
          req.chain,
          verifyingContract,
          req.mode === "safe_guard" ? "attestNonce" : "nonce",
          internalOpts?.rpcUrlOverride
        );

  const balances: Array<{ token: `0x${string}`; minDelta: bigint; symbol?: string }> = [];
  const coveredTokens = new Set<string>();

  for (const d of preflight.assetDeltas) {
    const tokenAddr: `0x${string}` = d.asset === "NATIVE_ETH" ? ZERO_ADDRESS : getAddress(d.asset);
    const raw = BigInt(d.deltaRaw);
    let minDelta: bigint;
    if (raw > 0n) {
      // Positive inflow: enforce receiving at least X * (1 - maxSlippageBps / 10000)
      minDelta = (raw * BigInt(10_000 - req.maxSlippageBps)) / 10_000n;
    } else if (raw < 0n) {
      // Negative outflow: enforce losing at most Y * (1 + maxLossBufferBps / 10000)
      const absOut = -raw;
      const maxLoss = (absOut * BigInt(10_000 + req.maxLossBufferBps) + 9_999n) / 10_000n;
      minDelta = -maxLoss;
    } else {
      minDelta = 0n;
    }
    balances.push({ token: tokenAddr, minDelta, symbol: d.symbol });
    coveredTokens.add(tokenAddr.toLowerCase());
  }

  // Protect native ETH against unexpected silent drain if not already in simulated deltas
  if (!coveredTokens.has(ZERO_ADDRESS.toLowerCase())) {
    balances.push({ token: ZERO_ADDRESS, minDelta: 0n, symbol: cfg.nativeSymbol });
    coveredTokens.add(ZERO_ADDRESS.toLowerCase());
  }

  // Enforce caller-specified protectedTokens cannot lose balance
  for (const pTok of req.protectedTokens) {
    const norm = getAddress(pTok);
    if (!coveredTokens.has(norm.toLowerCase())) {
      balances.push({ token: norm, minDelta: 0n });
      coveredTokens.add(norm.toLowerCase());
    }
  }

  // Approval rules from simulated ERC-20 approvals + explicit revocations in calldata
  const approvals: Array<{ token: `0x${string}`; spender: `0x${string}`; maxAllowance: bigint }> = [];
  const nftApprovals: Array<{ collection: `0x${string}`; operator: `0x${string}`; mustBeRevoked: boolean }> = [];
  const seenApprovals = new Set<string>();

  for (const ap of preflight.approvals) {
    if (ap.standard === "ERC20") {
      const tok = getAddress(ap.token);
      const spender = getAddress(ap.spender);
      const key = `${tok.toLowerCase()}:${spender.toLowerCase()}`;
      if (!seenApprovals.has(key)) {
        seenApprovals.add(key);
        approvals.push({ token: tok, spender, maxAllowance: BigInt(ap.amountRaw) });
      }
    }
  }

  if (dataHex.length >= 10) {
    try {
      const dec = decodeFunctionData({ abi: REVOKE_DECODE_ABI, data: dataHex });
      if (dec.functionName === "approve" && BigInt(dec.args[1]) === 0n) {
        const spender = getAddress(dec.args[0]);
        const key = `${toAddr.toLowerCase()}:${spender.toLowerCase()}`;
        if (!seenApprovals.has(key)) {
          seenApprovals.add(key);
          approvals.push({ token: toAddr, spender, maxAllowance: 0n });
        }
      } else if (dec.functionName === "setApprovalForAll" && dec.args[1] === false) {
        nftApprovals.push({ collection: toAddr, operator: getAddress(dec.args[0]), mustBeRevoked: true });
      }
    } catch {
      // Not a revoke call
    }
  }

  const pc: OnChainPostConditions = {
    deadline,
    maxBlock,
    nonce,
    balances: balances.map((b) => ({ token: b.token, minDelta: b.minDelta })),
    approvals,
    nftApprovals,
  };

  const serializedPc: SerializedPostConditions = {
    deadline: deadline.toString(),
    maxBlock: maxBlock.toString(),
    nonce: nonce.toString(),
    balances: balances.map(
      (b): SerializedBalanceRule => ({
        token: b.token,
        symbol: b.symbol,
        minDelta: b.minDelta.toString(),
      })
    ),
    approvals: approvals.map(
      (a): SerializedApprovalRule => ({
        token: a.token,
        spender: a.spender,
        maxAllowance: a.maxAllowance.toString(),
      })
    ),
    nftApprovals: nftApprovals.map(
      (n): SerializedNftApprovalRule => ({
        collection: n.collection,
        operator: n.operator,
        mustBeRevoked: n.mustBeRevoked,
      })
    ),
  };

  const { account: attester, ephemeralDevKey } = resolveAttester(internalOpts?.attesterPrivateKey);
  const dataHash = keccak256(dataHex);
  const expiresAtIso = new Date(Number(deadline) * 1000).toISOString();

  // 4. Sign EIP-712 attestation & encode ready-to-sign wrapped transaction
  if (req.mode === "eip7702") {
    const pcHash = hashPostConditions(pc);
    const domain = {
      name: "TxFirewallAccount",
      version: "1",
      chainId: BigInt(chainId),
      verifyingContract: fromAddr,
    } as const;
    const message = {
      account: fromAddr,
      target: toAddr,
      value: valueWei,
      dataHash,
      postConditionsHash: pcHash,
      nonce,
      deadline,
      maxBlock,
    } as const;

    const digest = hashTypedData({
      domain,
      types: EXECUTION_ATTESTATION_TYPES,
      primaryType: "ExecutionAttestation",
      message,
    });
    const signature = await attester.signTypedData({
      domain,
      types: EXECUTION_ATTESTATION_TYPES,
      primaryType: "ExecutionAttestation",
      message,
    });

    const wrappedData = req.requireAttestation
      ? encodeFunctionData({
          abi: TX_FIREWALL_ACCOUNT_ABI,
          functionName: "executeBound",
          args: [toAddr, valueWei, dataHex, pc, signature],
        })
      : encodeFunctionData({
          abi: TX_FIREWALL_ACCOUNT_ABI,
          functionName: "executeWithPostConditions",
          args: [toAddr, valueWei, dataHex, pc],
        });

    return {
      bound: true,
      mode: "eip7702",
      chain: req.chain,
      chainId,
      verdict: preflight.verdict,
      preflight,
      postConditions: serializedPc,
      attestation: {
        attester: attester.address,
        ephemeralDevKey,
        verifyingContract: fromAddr,
        domainName: "TxFirewallAccount",
        domainVersion: "1",
        postConditionsHash: pcHash,
        digest,
        signature,
        expiresAt: expiresAtIso,
      },
      wrappedTx: {
        to: fromAddr,
        data: wrappedData,
        value: "0",
        entrypoint: req.requireAttestation ? "executeBound" : "executeWithPostConditions",
        note: req.requireAttestation
          ? "Broadcast from authorized agent sessionKey (or owner) to the EIP-7702 delegated / TxFirewallAccount address. Reverts atomically if actual execution deviates from postConditions."
          : "Broadcast from account owner to enforce post-conditions on-chain without requiring attester signature verification.",
      },
    };
  }

  // Safe Guard mode (`TxFirewallSafeGuard`)
  const guardAddr = getAddress(req.guardAddress!);
  const ethRule = balances.find((b) => b.token === ZERO_ADDRESS);
  const minEthDelta = ethRule ? ethRule.minDelta : 0n;

  // Choose primary ERC-20 balance rule for SafeGuard single-watched-token transient check:
  // prefer the simulated non-ETH outflow (loss cap) or first non-ETH inflow
  const nonEthRules = balances.filter((b) => b.token !== ZERO_ADDRESS);
  const primaryTokenRule =
    nonEthRules.find((b) => b.minDelta < 0n) ?? nonEthRules.find((b) => b.minDelta > 0n) ?? nonEthRules[0];
  const watchedToken: `0x${string}` = primaryTokenRule ? primaryTokenRule.token : ZERO_ADDRESS;
  const minTokenDelta = primaryTokenRule ? primaryTokenRule.minDelta : 0n;

  const domain = {
    name: "TxFirewallSafeGuard",
    version: "1",
    chainId: BigInt(chainId),
    verifyingContract: guardAddr,
  } as const;
  const message = {
    safe: fromAddr,
    to: toAddr,
    value: valueWei,
    dataHash,
    operation: 0,
    nonce,
    deadline,
    minEthDelta,
    watchedToken,
    minTokenDelta,
  } as const;

  const digest = hashTypedData({
    domain,
    types: SAFE_ATTESTATION_TYPES,
    primaryType: "SafeAttestation",
    message,
  });
  const signature = await attester.signTypedData({
    domain,
    types: SAFE_ATTESTATION_TYPES,
    primaryType: "SafeAttestation",
    message,
  });

  const armData = encodeFunctionData({
    abi: TX_FIREWALL_SAFE_GUARD_ABI,
    functionName: "armAttestation",
    args: [toAddr, valueWei, dataHash, 0, deadline, minEthDelta, watchedToken, minTokenDelta, signature],
  });

  return {
    bound: true,
    mode: "safe_guard",
    chain: req.chain,
    chainId,
    verdict: preflight.verdict,
    preflight,
    postConditions: serializedPc,
    attestation: {
      attester: attester.address,
      ephemeralDevKey,
      verifyingContract: guardAddr,
      domainName: "TxFirewallSafeGuard",
      domainVersion: "1",
      digest,
      signature,
      expiresAt: expiresAtIso,
    },
    wrappedTx: {
      to: guardAddr,
      data: armData,
      value: "0",
      entrypoint: "armAttestation",
      note: "Submit armAttestation to TxFirewallSafeGuard right before Safe.execTransaction (or batch both). Safe.checkTransaction refuses any tx lacking this armed attestation, and Safe.checkAfterExecution reverts if ETH or watchedToken violates post-conditions.",
    },
    safeExecution: {
      safe: fromAddr,
      to: toAddr,
      value: valueWei.toString(),
      data: dataHex,
      operation: 0,
      minEthDelta: minEthDelta.toString(),
      watchedToken,
      minTokenDelta: minTokenDelta.toString(),
    },
  };
}
