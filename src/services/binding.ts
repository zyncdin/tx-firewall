import {
  decodeAbiParameters,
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
import { ethCallRaw, ethGetCode, evmRpcCall } from "../engines/evm/rpc.ts";
import type {
  SerializedApprovalRule,
  SerializedBalanceRule,
  SerializedNftApprovalRule,
  SerializedPostConditions,
  TxBindRequest,
  TxBindResponse,
} from "../types.ts";

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000" as `0x${string}`;

/** Matches MAX_RULES in TxFirewallSafeGuard; applied to both wrapper modes so nothing is ever silently truncated. */
const MAX_ONCHAIN_RULES = 16;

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

export const SAFE_POST_CONDITIONS_TUPLE_PARAM = {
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
  ],
} as const;

/**
 * Owner-policy views exposed under the same names by BOTH TxFirewallAccount and TxFirewallSafeGuard.
 * The attester reads them before signing so the caller gets a clear refusal instead of an on-chain revert.
 */
export const OWNER_POLICY_VIEWS_ABI = [
  {
    type: "function",
    name: "allowUncappedOutflows",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "isSpenderAllowed",
    stateMutability: "view",
    inputs: [{ name: "spender", type: "address" }],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "isTokenCallAllowed",
    stateMutability: "view",
    inputs: [
      { name: "target", type: "address" },
      { name: "selector", type: "bytes4" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "getSpendCap",
    stateMutability: "view",
    inputs: [{ name: "token", type: "address" }],
    outputs: [
      { name: "perTxCap", type: "uint256" },
      { name: "dailyCap", type: "uint256" },
      { name: "spentRolling24h", type: "uint256" },
    ],
  },
  {
    type: "function",
    name: "getProtectedTokens",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "address[]" }],
  },
] as const;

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
    name: "allowWarnAttestations",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "enforceTargetAllowlist",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "isTargetAllowed",
    stateMutability: "view",
    inputs: [{ name: "target", type: "address" }],
    outputs: [{ name: "", type: "bool" }],
  },
  ...OWNER_POLICY_VIEWS_ABI,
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
    name: "trustedAttester",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "address" }],
  },
  {
    type: "function",
    name: "allowWarnAttestations",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "enforceTargetAllowlist",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "allowedTargets",
    stateMutability: "view",
    inputs: [{ name: "", type: "address" }],
    outputs: [{ name: "", type: "bool" }],
  },
  ...OWNER_POLICY_VIEWS_ABI,
  {
    type: "function",
    name: "safe",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "address" }],
  },
  {
    type: "function",
    name: "allowModules",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "safeHasModules",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "hashPostConditions",
    stateMutability: "pure",
    inputs: [SAFE_POST_CONDITIONS_TUPLE_PARAM],
    outputs: [{ name: "", type: "bytes32" }],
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
      SAFE_POST_CONDITIONS_TUPLE_PARAM,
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
    { name: "postConditionsHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint64" },
    { name: "maxBlock", type: "uint64" },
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

export interface OnChainSafePostConditions {
  deadline: bigint;
  maxBlock: bigint;
  nonce: bigint;
  balances: Array<{ token: `0x${string}`; minDelta: bigint }>;
  approvals: Array<{ token: `0x${string}`; spender: `0x${string}`; maxAllowance: bigint }>;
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
      eip7702DelegateAddress: APP_CONFIG.txFirewallAccountAddress
        ? getAddress(APP_CONFIG.txFirewallAccountAddress)
        : null,
      safeGuard: "contracts/src/TxFirewallSafeGuard.sol",
    },
  };
}

export function hashPostConditions(pc: OnChainPostConditions): Hex {
  return keccak256(encodeAbiParameters([POST_CONDITIONS_TUPLE_PARAM], [pc]));
}

export function hashSafePostConditions(pc: OnChainSafePostConditions): Hex {
  return keccak256(encodeAbiParameters([SAFE_POST_CONDITIONS_TUPLE_PARAM], [pc]));
}

async function readBoolView(
  chain: EvmChain,
  contractAddr: `0x${string}`,
  data: Hex,
  rpcUrlOverride?: string
): Promise<boolean | null> {
  const raw = await ethCallRaw(chain, contractAddr, data, rpcUrlOverride);
  if (!raw || raw === "0x" || raw.length < 66) return null;
  try {
    return BigInt(raw.slice(0, 66)) !== 0n;
  } catch {
    return null;
  }
}

async function readAddressView(
  chain: EvmChain,
  contractAddr: `0x${string}`,
  data: Hex,
  rpcUrlOverride?: string
): Promise<`0x${string}` | null> {
  const raw = await ethCallRaw(chain, contractAddr, data, rpcUrlOverride);
  if (!raw || raw === "0x" || raw.length < 66) return null;
  const addrHex = raw.slice(26, 66);
  if (!/^[0-9a-fA-F]{40}$/.test(addrHex)) return null;
  return getAddress(`0x${addrHex}`);
}

async function readOnChainNonce(
  chain: EvmChain,
  contractAddr: `0x${string}`,
  fnName: "nonce" | "attestNonce",
  rpcUrlOverride?: string
): Promise<bigint | null> {
  const data =
    fnName === "nonce"
      ? encodeFunctionData({ abi: TX_FIREWALL_ACCOUNT_ABI, functionName: "nonce" })
      : encodeFunctionData({ abi: TX_FIREWALL_SAFE_GUARD_ABI, functionName: "attestNonce" });

  const raw = await ethCallRaw(chain, contractAddr, data, rpcUrlOverride);
  if (!raw || raw === "0x" || raw.length < 66) return null;
  try {
    return BigInt(raw.slice(0, 66));
  } catch {
    return null;
  }
}

/** Owner-protected tokens (balance may never decrease). Returns null when the list cannot be read. */
async function readProtectedTokens(
  chain: EvmChain,
  contractAddr: `0x${string}`,
  rpcUrlOverride?: string
): Promise<string[] | null> {
  const raw = await ethCallRaw(
    chain,
    contractAddr,
    encodeFunctionData({ abi: OWNER_POLICY_VIEWS_ABI, functionName: "getProtectedTokens" }),
    rpcUrlOverride
  );
  if (!raw || raw.length < 2 + 64 * 2) return null;
  try {
    const [list] = decodeAbiParameters([{ type: "address[]" }], raw as Hex);
    return list.map((a) => a.toLowerCase());
  } catch {
    return null;
  }
}

async function readSpendCap(
  chain: EvmChain,
  contractAddr: `0x${string}`,
  token: `0x${string}`,
  rpcUrlOverride?: string
): Promise<{ perTxCap: bigint; dailyCap: bigint; spentRolling24h: bigint } | null> {
  const raw = await ethCallRaw(
    chain,
    contractAddr,
    encodeFunctionData({ abi: OWNER_POLICY_VIEWS_ABI, functionName: "getSpendCap", args: [token] }),
    rpcUrlOverride
  );
  if (!raw || raw.length < 2 + 64 * 3) return null;
  try {
    return {
      perTxCap: BigInt(`0x${raw.slice(2, 66)}`),
      dailyCap: BigInt(`0x${raw.slice(66, 130)}`),
      spentRolling24h: BigInt(`0x${raw.slice(130, 194)}`),
    };
  } catch {
    return null;
  }
}

/**
 * Mirrors the owner policy the contracts enforce on-chain for session-key / Safe execution:
 *   - allowances may only be granted to owner-allowlisted spenders
 *   - balances may only decrease for assets with a spend cap (unless the owner opted out)
 *   - per-tx and rolling-24h caps
 *   - owner-protected tokens never decrease
 * Returns a refusal reason, or null when the transaction fits the policy. Fails closed if the policy cannot be read.
 */
async function checkOwnerPolicy(params: {
  chain: EvmChain;
  policyContract: `0x${string}`;
  grantSpenders: `0x${string}`[];
  grantApprovalTokens: `0x${string}`[];
  outflows: Array<{ token: `0x${string}`; amount: bigint; symbol?: string }>;
  /** Direct call target and its 4-byte selector (0x00000000 for empty calldata) */
  target: `0x${string}`;
  selector: Hex;
  rpcUrlOverride?: string;
}): Promise<string | null> {
  const { chain, policyContract, grantSpenders, grantApprovalTokens, outflows, target, selector, rpcUrlOverride } = params;

  const [tokenCallAllowed, allowUncapped, spenderFlags, caps, protectedTokens] = await Promise.all([
    readBoolView(
      chain,
      policyContract,
      encodeFunctionData({ abi: OWNER_POLICY_VIEWS_ABI, functionName: "isTokenCallAllowed", args: [target, selector] }),
      rpcUrlOverride
    ),
    readBoolView(
      chain,
      policyContract,
      encodeFunctionData({ abi: OWNER_POLICY_VIEWS_ABI, functionName: "allowUncappedOutflows" }),
      rpcUrlOverride
    ),
    Promise.all(
      grantSpenders.map((sp) =>
        readBoolView(
          chain,
          policyContract,
          encodeFunctionData({ abi: OWNER_POLICY_VIEWS_ABI, functionName: "isSpenderAllowed", args: [sp] }),
          rpcUrlOverride
        )
      )
    ),
    Promise.all(outflows.map((o) => readSpendCap(chain, policyContract, o.token, rpcUrlOverride))),
    readProtectedTokens(chain, policyContract, rpcUrlOverride),
  ]);

  if (
    tokenCallAllowed === null ||
    allowUncapped === null ||
    protectedTokens === null ||
    spenderFlags.some((f) => f === null) ||
    caps.some((c) => c === null)
  ) {
    return `Could not read the owner policy (token-function allowlist / spender allowlist / spend caps / protected tokens) from ${policyContract}; fail-closed policy refuses to sign.`;
  }

  for (const o of outflows) {
    if (protectedTokens.includes(o.token.toLowerCase())) {
      return `Outflow of ${o.amount.toString()} ${o.token} is forbidden: the owner marked it as a protected token on ${policyContract}, and protected tokens can never decrease in a guarded transaction.`;
    }
  }

  for (const tok of grantApprovalTokens) {
    if (protectedTokens.includes(tok.toLowerCase())) {
      return `Approving ${tok} is forbidden: the owner marked it as a protected token on ${policyContract}, and agents cannot grant non-zero allowances on protected tokens.`;
    }
  }

  if (tokenCallAllowed !== true) {
    return `Function ${selector} is not allowed on ${target}: it is a capped / protected token, where an agent may only call standard ERC-20 functions unless the owner calls setTokenFunctionAllowed(${target}, ${selector}, true).`;
  }

  for (let i = 0; i < grantSpenders.length; i++) {
    if (spenderFlags[i] !== true) {
      return `Spender ${grantSpenders[i]} is not on the owner's on-chain spender allowlist for ${policyContract}; the owner must call setSpenderAllowed(${grantSpenders[i]}, true) before an agent can approve it.`;
    }
  }

  for (let i = 0; i < outflows.length; i++) {
    const o = outflows[i]!;
    const cap = caps[i]!;
    const label = o.token === ZERO_ADDRESS ? `native ${o.symbol ?? "ETH"}` : o.token;
    const hasCap = cap.perTxCap > 0n || cap.dailyCap > 0n;
    if (!hasCap) {
      if (allowUncapped !== true) {
        return `Outflow of ${label} has no owner spend cap on ${policyContract}; session keys may only spend capped assets (owner must call setSpendCap, or explicitly opt out with setAllowUncappedOutflows(true)).`;
      }
      continue;
    }
    if (cap.perTxCap > 0n && o.amount > cap.perTxCap) {
      return `Outflow of ${o.amount.toString()} ${label} exceeds the owner's per-transaction cap (${cap.perTxCap.toString()}).`;
    }
    if (cap.dailyCap > 0n && cap.spentRolling24h + o.amount > cap.dailyCap) {
      return `Outflow of ${o.amount.toString()} ${label} would exceed the owner's rolling 24h cap (${(cap.spentRolling24h + o.amount).toString()} > ${cap.dailyCap.toString()}).`;
    }
  }

  return null;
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
  const verifyingContract = req.mode === "safe_guard" ? getAddress(req.guardAddress!) : fromAddr;
  const { account: attester, ephemeralDevKey } = resolveAttester(internalOpts?.attesterPrivateKey);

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

  // 1. Run preflight + inspect on-chain guard bytecode and owner-configured policy in parallel
  const isSafeMode = req.mode === "safe_guard";
  const [preflight, guardCode, onChainAttester, ownerAllowWarn, enforceAllowlist, targetAllowed, onChainNonce] =
    await Promise.all([
      runEvmTxPreflight(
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
      ),
      ethGetCode(req.chain, verifyingContract, internalOpts?.rpcUrlOverride).catch(() => "0x" as Hex),
      readAddressView(
        req.chain,
        verifyingContract,
        encodeFunctionData({
          abi: isSafeMode ? TX_FIREWALL_SAFE_GUARD_ABI : TX_FIREWALL_ACCOUNT_ABI,
          functionName: "trustedAttester",
        }),
        internalOpts?.rpcUrlOverride
      ),
      readBoolView(
        req.chain,
        verifyingContract,
        encodeFunctionData({
          abi: isSafeMode ? TX_FIREWALL_SAFE_GUARD_ABI : TX_FIREWALL_ACCOUNT_ABI,
          functionName: "allowWarnAttestations",
        }),
        internalOpts?.rpcUrlOverride
      ),
      readBoolView(
        req.chain,
        verifyingContract,
        encodeFunctionData({
          abi: isSafeMode ? TX_FIREWALL_SAFE_GUARD_ABI : TX_FIREWALL_ACCOUNT_ABI,
          functionName: "enforceTargetAllowlist",
        }),
        internalOpts?.rpcUrlOverride
      ),
      readBoolView(
        req.chain,
        verifyingContract,
        isSafeMode
          ? encodeFunctionData({ abi: TX_FIREWALL_SAFE_GUARD_ABI, functionName: "allowedTargets", args: [toAddr] })
          : encodeFunctionData({ abi: TX_FIREWALL_ACCOUNT_ABI, functionName: "isTargetAllowed", args: [toAddr] }),
        internalOpts?.rpcUrlOverride
      ),
      req.nonce !== undefined
        ? Promise.resolve(BigInt(req.nonce))
        : readOnChainNonce(
            req.chain,
            verifyingContract,
            isSafeMode ? "attestNonce" : "nonce",
            internalOpts?.rpcUrlOverride
          ),
    ]);

  const refuse = (reason: string): TxBindResponse => ({
    bound: false,
    refusedReason: reason,
    mode: req.mode,
    chain: req.chain,
    chainId,
    verdict: preflight.verdict,
    preflight,
    postConditions: null,
    attestation: null,
    wrappedTx: null,
  });

  // 2. Enforce structural guard & self-call safety BEFORE ever signing!
  //    a) Block self-calls on BOTH EIP-7702 accounts and Safe guards (blocks setGuard(0), enableModule, addOwner, setTrustedAttester!)
  if (toAddr.toLowerCase() === fromAddr.toLowerCase() || toAddr.toLowerCase() === verifyingContract.toLowerCase()) {
    return refuse(
      `Self-calls and guard-target calls (to=${toAddr}) are strictly forbidden via attester (blocks setGuard/enableModule/addOwner/setTrustedAttester takeover).`
    );
  }

  //    b) Refuse plain EOAs / undeployed guards (must actually have TxFirewallAccount or TxFirewallSafeGuard installed!)
  const hasGuardBytecode = guardCode && guardCode !== "0x" && guardCode.length > 2;
  if (!hasGuardBytecode) {
    return refuse(
      isSafeMode
        ? `No TxFirewallSafeGuard bytecode found at guardAddress ${verifyingContract}; deploy and install the guard before requesting attestations.`
        : `No TxFirewallAccount bytecode/EIP-7702 delegation found at ${fromAddr}; delegate or deploy TxFirewallAccount first.`
    );
  }

  //    c) Verify the target contract actually implements TxFirewall guard interface and trusts this attester
  if (onChainAttester === null || onChainNonce === null) {
    return refuse(
      `Contract at ${verifyingContract} does not implement TxFirewall guard views (trustedAttester/nonce); refusing to sign for non-TxFirewall contract.`
    );
  }
  if (req.requireAttestation && onChainAttester.toLowerCase() !== attester.address.toLowerCase()) {
    return refuse(
      `On-chain trustedAttester (${onChainAttester}) on ${verifyingContract} does not match this server's attester (${attester.address}).`
    );
  }

  //    c2) Safe mode: the guard must actually belong to the Safe being simulated
  if (isSafeMode) {
    const guardSafe = await readAddressView(
      req.chain,
      verifyingContract,
      encodeFunctionData({ abi: TX_FIREWALL_SAFE_GUARD_ABI, functionName: "safe" }),
      internalOpts?.rpcUrlOverride
    );
    if (guardSafe === null || guardSafe.toLowerCase() !== fromAddr.toLowerCase()) {
      return refuse(
        `Guard ${verifyingContract} protects Safe ${guardSafe ?? "(unreadable)"}, not ${fromAddr}; refusing to sign for a mismatched Safe/guard pair.`
      );
    }
  }

  //    c3) Safe mode: modules execute without consulting the guard, so nothing signed here would bound them.
  //        Refuse while any module is enabled unless the guard owner explicitly accepted that on-chain.
  if (isSafeMode) {
    const [hasModules, modulesAccepted] = await Promise.all([
      readBoolView(
        req.chain,
        verifyingContract,
        encodeFunctionData({ abi: TX_FIREWALL_SAFE_GUARD_ABI, functionName: "safeHasModules" }),
        internalOpts?.rpcUrlOverride
      ),
      readBoolView(
        req.chain,
        verifyingContract,
        encodeFunctionData({ abi: TX_FIREWALL_SAFE_GUARD_ABI, functionName: "allowModules" }),
        internalOpts?.rpcUrlOverride
      ),
    ]);
    if (hasModules === null || modulesAccepted === null) {
      return refuse(`Could not read the module state of Safe ${fromAddr} through guard ${verifyingContract}; fail-closed policy refuses to sign.`);
    }
    if (hasModules && !modulesAccepted) {
      return refuse(
        `Safe ${fromAddr} has at least one module enabled. Modules execute without consulting the guard, so they can move funds outside every limit. Disable the modules, or have the guard owner call setAllowModules(true) to accept the risk.`
      );
    }
  }

  //    d) Respect on-chain owner target allowlist before signing (fail closed if unreadable)
  if (enforceAllowlist === null) {
    return refuse(
      `Could not read enforceTargetAllowlist policy from ${verifyingContract}; fail-closed policy refuses to sign.`
    );
  }
  if (enforceAllowlist === true && targetAllowed !== true) {
    return refuse(
      `Target ${toAddr} is not on the owner-configured on-chain allowlist for ${verifyingContract}. Targets are closed by default: the owner must call setTargetAllowed(${toAddr}, true) first (or opt out with setPolicy(false, ...)).`
    );
  }

  // 3. Fail-closed simulation & verdict enforcement (allowWarn is strictly OWNER-controlled on-chain!)
  if (!preflight.simulation.succeeded) {
    return refuse(
      `Simulation reverted (${preflight.simulation.revertReason ?? "unknown reason"}); refusing to issue binding attestation.`
    );
  }

  if (preflight.verdict === "BLOCK") {
    const topFlags = preflight.riskFlags
      .filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
      .map((f) => f.code)
      .join(", ");
    return refuse(`Verdict is BLOCK (${topFlags || "critical risk"}); refusing to issue binding attestation.`);
  }

  if (preflight.verdict === "UNKNOWN") {
    return refuse(`Verdict is UNKNOWN (incomplete security coverage); fail-closed policy refuses to sign.`);
  }

  if (preflight.verdict === "WARN") {
    // Agent/caller can NEVER unilaterally bypass WARN; on-chain owner must explicitly opt in via setPolicy(..., true)
    if (ownerAllowWarn !== true) {
      return refuse(
        `Verdict is WARN and on-chain owner policy has allowWarnAttestations=false; agent cannot override WARN verdicts.`
      );
    }
    if (!req.allowWarn) {
      return refuse(
        `Verdict is WARN; owner allows WARN attestations on-chain, but caller did not explicitly set allowWarn=true.`
      );
    }
  }

  // 4. Derive strict on-chain PostConditions from simulated deltas + approvals + protectedTokens
  const nowSec = internalOpts?.nowUnixSec ?? Math.floor(Date.now() / 1000);
  const deadline = BigInt(nowSec + req.ttlSeconds);
  const drift = req.maxBlockDrift ?? (req.chain === "ethereum" ? 5 : 15);
  const simBlock = preflight.simulation.blockNumber ?? 0;
  const maxBlock = drift === 0 || simBlock === 0 ? 0n : BigInt(simBlock + drift);
  const nonce = onChainNonce;

  const balances: Array<{ token: `0x${string}`; minDelta: bigint; symbol?: string }> = [];
  const coveredTokens = new Set<string>();

  for (const d of preflight.assetDeltas) {
    const tokenAddr: `0x${string}` = d.asset === "NATIVE_ETH" ? ZERO_ADDRESS : getAddress(d.asset);
    const raw = BigInt(d.deltaRaw);
    let minDelta: bigint;
    if (raw > 0n) {
      minDelta = (raw * BigInt(10_000 - req.maxSlippageBps)) / 10_000n;
    } else if (raw < 0n) {
      const absOut = -raw;
      const maxLoss = (absOut * BigInt(10_000 + req.maxLossBufferBps) + 9_999n) / 10_000n;
      minDelta = -maxLoss;
    } else {
      minDelta = 0n;
    }
    balances.push({ token: tokenAddr, minDelta, symbol: d.symbol });
    coveredTokens.add(tokenAddr.toLowerCase());
  }

  if (!coveredTokens.has(ZERO_ADDRESS.toLowerCase())) {
    balances.push({ token: ZERO_ADDRESS, minDelta: 0n, symbol: cfg.nativeSymbol });
    coveredTokens.add(ZERO_ADDRESS.toLowerCase());
  }

  for (const pTok of req.protectedTokens) {
    const norm = getAddress(pTok);
    if (!coveredTokens.has(norm.toLowerCase())) {
      balances.push({ token: norm, minDelta: 0n });
      coveredTokens.add(norm.toLowerCase());
    }
  }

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

  // Never silently drop rules: the on-chain guards accept at most 16 of each, so refuse rather than truncate
  if (balances.length > MAX_ONCHAIN_RULES || approvals.length > MAX_ONCHAIN_RULES) {
    return refuse(
      `Transaction touches ${balances.length} assets / ${approvals.length} approvals, more than the ${MAX_ONCHAIN_RULES} post-condition rules the on-chain guard can enforce; refusing to sign a partially-bound transaction.`
    );
  }

  // 4b. Owner policy for agent execution (session key via executeBound, or any Safe transaction).
  //     The contracts enforce this on-chain regardless; checking here gives a clear refusal up front.
  if (isSafeMode || req.requireAttestation) {
    const grantSpenders = Array.from(
      new Set(preflight.approvals.filter((a) => /^0x[0-9a-fA-F]{40}$/.test(a.spender)).map((a) => getAddress(a.spender)))
    );
    const grantApprovalTokensSet = new Set<`0x${string}`>();
    for (const a of preflight.approvals) {
      if (/^0x[0-9a-fA-F]{40}$/.test(a.token) && BigInt(a.amountRaw || "0") > 0n) {
        grantApprovalTokensSet.add(getAddress(a.token));
      }
    }
    // Mirror Permit2.approve(address token, address spender, uint160 amount, uint48 expiration)
    if (dataHex.length >= 266 && dataHex.slice(0, 10).toLowerCase() === "0x87517c45") {
      try {
        const [p2Token, p2Spender, p2Amount] = decodeAbiParameters(
          [{ type: "address" }, { type: "address" }, { type: "uint160" }, { type: "uint48" }],
          `0x${dataHex.slice(10)}` as Hex
        );
        if (p2Amount > 0n) {
          grantApprovalTokensSet.add(getAddress(p2Token));
          const normSpender = getAddress(p2Spender);
          if (!grantSpenders.some((s) => s.toLowerCase() === normSpender.toLowerCase())) {
            grantSpenders.push(normSpender);
          }
        }
      } catch {
        // Malformed Permit2 calldata will revert on-chain
      }
    }
    const grantApprovalTokens = Array.from(grantApprovalTokensSet);
    const outflows = balances
      .filter((b) => b.minDelta < 0n)
      .map((b) => {
        const sim = preflight.assetDeltas.find(
          (d) => (d.asset === "NATIVE_ETH" ? ZERO_ADDRESS : d.asset).toLowerCase() === b.token.toLowerCase()
        );
        const simulated = sim ? -BigInt(sim.deltaRaw) : -b.minDelta;
        return { token: b.token, amount: simulated > 0n ? simulated : -b.minDelta, symbol: b.symbol };
      });

    const policyRefusal = await checkOwnerPolicy({
      chain: req.chain,
      policyContract: verifyingContract,
      grantSpenders,
      grantApprovalTokens,
      outflows,
      target: toAddr,
      selector: (dataHex.length >= 10 ? dataHex.slice(0, 10) : "0x00000000") as Hex,
      rpcUrlOverride: internalOpts?.rpcUrlOverride,
    });
    if (policyRefusal) return refuse(policyRefusal);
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

  const dataHash = keccak256(dataHex);
  const expiresAtIso = new Date(Number(deadline) * 1000).toISOString();

  // 5. Sign EIP-712 attestation & encode ready-to-sign wrapped transaction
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
          ? "Broadcast from authorized agent sessionKey (or owner) to the EIP-7702 delegated / TxFirewallAccount address. Reverts atomically if actual execution deviates from postConditions or violates owner spend caps / allowlist."
          : "Broadcast from account owner to enforce post-conditions on-chain without requiring attester signature verification.",
      },
    };
  }

  // Safe Guard mode (`TxFirewallSafeGuard` — full multi-token BalanceRule[] + ApprovalRule[] enforcement!)
  const safePc: OnChainSafePostConditions = {
    deadline,
    maxBlock,
    nonce,
    balances: pc.balances,
    approvals: pc.approvals,
  };
  const safePcHash = hashSafePostConditions(safePc);
  const guardAddr = getAddress(req.guardAddress!);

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
    postConditionsHash: safePcHash,
    nonce,
    deadline,
    maxBlock,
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
    args: [toAddr, valueWei, dataHash, 0, safePc, signature],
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
      postConditionsHash: safePcHash,
      digest,
      signature,
      expiresAt: expiresAtIso,
    },
    wrappedTx: {
      to: guardAddr,
      data: armData,
      value: "0",
      entrypoint: "armAttestation",
      note: "Submit armAttestation to TxFirewallSafeGuard before Safe.execTransaction (with gasPrice=0, gasToken=0, refundReceiver=0). Enforces ALL balance & approval rules atomically across checkTransaction -> checkAfterExecution.",
    },
    safeExecution: {
      safe: fromAddr,
      to: toAddr,
      value: valueWei.toString(),
      data: dataHex,
      operation: 0,
      balanceRuleCount: safePc.balances.length,
      approvalRuleCount: safePc.approvals.length,
    },
  };
}
