import { decodeErrorResult, encodeFunctionData, parseAbi, type Hex } from "viem";
import { APP_CONFIG, EVM_CHAINS, type EvmChain } from "../../config.ts";

interface JsonRpcResponse<T> {
  jsonrpc: string;
  id: number;
  result?: T;
  error?: { code: number; message: string; data?: string };
}

export interface SimulateCallResult {
  returnData: Hex;
  logs?: Array<{
    address: string;
    topics: string[];
    data: Hex;
  }>;
  gasUsed: Hex;
  status: Hex; // "0x1" success, "0x0" revert
  error?: { code?: number; message?: string; data?: Hex };
}

export interface SimulateBlockResult {
  number: Hex;
  hash?: Hex;
  timestamp: Hex;
  gasUsed: Hex;
  baseFeePerGas?: Hex;
  calls: SimulateCallResult[];
}

export interface CallTraceFrame {
  type: string;
  from: string;
  to?: string;
  value?: Hex;
  gas?: Hex;
  gasUsed?: Hex;
  input?: Hex;
  output?: Hex;
  error?: string;
  revertReason?: string;
  calls?: CallTraceFrame[];
}

export class EvmRpcError extends Error {
  constructor(
    message: string,
    public readonly code?: number,
    public readonly data?: string
  ) {
    super(message);
    this.name = "EvmRpcError";
  }
}

let rpcReqId = 1;

export function redactUpstreamUrls(message: string): string {
  return message.replace(/https?:\/\/[^\s"'`<>]+/gi, "[upstream-rpc]");
}

export async function evmRpcCall<T>(
  chain: EvmChain,
  method: string,
  params: unknown[],
  timeoutMs = APP_CONFIG.simTimeoutMs,
  rpcUrlOverride?: string
): Promise<{ result: T; rpcUrl: string }> {
  const rpcs = rpcUrlOverride ? [rpcUrlOverride] : EVM_CHAINS[chain].rpcs;
  let lastError: Error | null = null;

  // Try each RPC up to 2 passes on transient network/socket drops (single pass if custom override)
  const attempts = rpcUrlOverride ? [rpcUrlOverride] : [...rpcs, rpcs[0]!].filter(Boolean);

  for (const rpcUrl of attempts) {
    try {
      const res = await fetch(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": "tx-firewall/2.0", Connection: "close" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: rpcReqId++,
          method,
          params,
        }),
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!res.ok) {
        lastError = new Error(`Upstream RPC returned HTTP ${res.status} for ${chain}:${method}`);
        continue;
      }

      const json = (await res.json()) as JsonRpcResponse<T>;
      if (json.error) {
        const msg = redactUpstreamUrls(json.error.message || "RPC error");
        const isRetriable =
          json.error.code === -32601 ||
          json.error.code === -32005 ||
          json.error.code === -32000 ||
          json.error.code === 429 ||
          /does not exist|not available|not supported|limit|rate|timeout|header not found|block not found|internal error/i.test(msg);
        if (isRetriable) {
          lastError = new EvmRpcError(msg, json.error.code, json.error.data);
          continue;
        }
        throw new EvmRpcError(msg, json.error.code, json.error.data);
      }

      if (json.result === undefined) {
        lastError = new Error(`Upstream RPC returned empty result for ${chain}:${method}`);
        continue;
      }

      return { result: json.result, rpcUrl };
    } catch (err) {
      if (err instanceof EvmRpcError && err.code !== -32601 && err.code !== -32005 && err.code !== -32000 && err.code !== 429) {
        throw err;
      }
      const rawMsg = err instanceof Error ? err.message : String(err);
      lastError = new Error(redactUpstreamUrls(rawMsg));
    }
  }

  throw lastError ?? new Error(`All upstream RPCs failed for ${chain}:${method}`);
}

export async function ethSimulateV1(
  chain: EvmChain,
  payload: {
    blockStateCalls: Array<{
      blockOverrides?: Record<string, string>;
      stateOverrides?: Record<string, { balance?: Hex; nonce?: Hex; code?: Hex; stateDiff?: Record<Hex, Hex> }>;
      calls: Array<{
        from?: string;
        to?: string;
        data?: Hex;
        value?: Hex;
        gas?: Hex;
      }>;
    }>;
    traceTransfers?: boolean;
    validation?: boolean;
  },
  rpcUrlOverride?: string,
  /** Base block to simulate on top of (hex block number or "latest"). Pin it to make several simulations consistent. */
  blockTag: string = "latest"
): Promise<{ blocks: SimulateBlockResult[]; rpcUrl: string }> {
  const { result, rpcUrl } = await evmRpcCall<SimulateBlockResult[]>(
    chain,
    "eth_simulateV1",
    [
      {
        traceTransfers: true,
        validation: false,
        ...payload,
      },
      blockTag,
    ],
    APP_CONFIG.simTimeoutMs,
    rpcUrlOverride
  );
  return { blocks: result, rpcUrl };
}

export async function tryDebugTraceCall(
  chain: EvmChain,
  tx: { from: string; to: string; data: Hex; value: Hex; gas?: Hex },
  rpcUrlOverride?: string
): Promise<CallTraceFrame | null> {
  try {
    const { result } = await evmRpcCall<CallTraceFrame>(
      chain,
      "debug_traceCall",
      [tx, "latest", { tracer: "callTracer", tracerConfig: { withLog: false } }],
      Math.min(APP_CONFIG.simTimeoutMs, 3000),
      rpcUrlOverride
    );
    return result;
  } catch {
    return null;
  }
}

export async function ethGetCode(chain: EvmChain, address: string, rpcUrlOverride?: string): Promise<Hex> {
  const { result } = await evmRpcCall<Hex>(chain, "eth_getCode", [address, "latest"], APP_CONFIG.simTimeoutMs, rpcUrlOverride);
  return result;
}

export async function ethGetStorageAt(
  chain: EvmChain,
  address: string,
  slot: Hex,
  rpcUrlOverride?: string
): Promise<Hex> {
  const { result } = await evmRpcCall<Hex>(
    chain,
    "eth_getStorageAt",
    [address, slot, "latest"],
    APP_CONFIG.simTimeoutMs,
    rpcUrlOverride
  );
  return result;
}

/**
 * EIP-7702 delegation designator: an EOA whose code is exactly 0xef0100 || <20-byte delegate address> (23 bytes).
 * Calls to such an account execute the delegate's code in the EOA's own context. Returns the delegate, or null.
 */
export function parseEip7702Delegate(code: string | null | undefined): `0x${string}` | null {
  if (!code) return null;
  const m = code.toLowerCase().match(/^0xef0100([0-9a-f]{40})$/);
  return m ? (`0x${m[1]}` as `0x${string}`) : null;
}

export async function ethGetBalance(chain: EvmChain, address: string, rpcUrlOverride?: string): Promise<bigint | null> {
  try {
    const { result } = await evmRpcCall<Hex>(
      chain,
      "eth_getBalance",
      [address, "latest"],
      APP_CONFIG.simTimeoutMs,
      rpcUrlOverride
    );
    return BigInt(result);
  } catch {
    return null;
  }
}

export async function ethCallRaw(
  chain: EvmChain,
  to: string,
  data: Hex,
  rpcUrlOverride?: string
): Promise<Hex | null> {
  try {
    const { result } = await evmRpcCall<Hex>(
      chain,
      "eth_call",
      [{ to, data }, "latest"],
      APP_CONFIG.simTimeoutMs,
      rpcUrlOverride
    );
    return result;
  } catch {
    return null;
  }
}

const OP_ORACLE_ABI = parseAbi(["function getL1Fee(bytes memory _data) view returns (uint256)"]);

export async function estimateOpStackL1Fee(
  chain: EvmChain,
  calldata: Hex,
  rpcUrlOverride?: string
): Promise<bigint | null> {
  const oracle = EVM_CHAINS[chain].opGasPriceOracle;
  if (!oracle) return null;
  try {
    const encoded = encodeFunctionData({
      abi: OP_ORACLE_ABI,
      functionName: "getL1Fee",
      args: [calldata],
    });
    const raw = await ethCallRaw(chain, oracle, encoded, rpcUrlOverride);
    if (!raw || raw === "0x") return null;
    return BigInt(raw);
  } catch {
    return null;
  }
}

const EIP1967_IMPL_SLOT: Hex = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_BEACON_SLOT: Hex = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const OZ_LEGACY_IMPL_SLOT: Hex = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";

function extractAddressFromSlot(slotVal: Hex | null): `0x${string}` | null {
  if (!slotVal || slotVal === "0x" || /^0x0+$/.test(slotVal)) return null;
  const clean = slotVal.slice(2).padStart(64, "0");
  const addrHex = clean.slice(24, 64);
  if (/^0+$/.test(addrHex)) return null;
  return `0x${addrHex}` as `0x${string}`;
}

export async function resolveEvmProxy(
  chain: EvmChain,
  address: string,
  code: Hex
): Promise<{ isProxy: boolean; proxyType?: string; implementation?: `0x${string}` }> {
  const hex = code.toLowerCase();
  const eip1167 = hex.match(/^0x363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/);
  if (eip1167?.[1]) {
    return {
      isProxy: true,
      proxyType: "EIP-1167",
      implementation: `0x${eip1167[1]}` as `0x${string}`,
    };
  }

  const [slot1967, slotBeacon, slotLegacy] = await Promise.all([
    ethGetStorageAt(chain, address, EIP1967_IMPL_SLOT).catch(() => null),
    ethGetStorageAt(chain, address, EIP1967_BEACON_SLOT).catch(() => null),
    ethGetStorageAt(chain, address, OZ_LEGACY_IMPL_SLOT).catch(() => null),
  ]);

  const impl1967 = extractAddressFromSlot(slot1967);
  if (impl1967) return { isProxy: true, proxyType: "EIP-1967", implementation: impl1967 };

  const beacon = extractAddressFromSlot(slotBeacon);
  if (beacon) return { isProxy: true, proxyType: "EIP-1967-BEACON", implementation: beacon };

  const legacy = extractAddressFromSlot(slotLegacy);
  if (legacy) return { isProxy: true, proxyType: "OZ-LEGACY", implementation: legacy };

  return { isProxy: false };
}

const DANGEROUS_SELECTORS: Array<{ selector: string; name: string }> = [
  { selector: "40c10f19", name: "mint(address,uint256)" },
  { selector: "a0712d68", name: "mint(uint256)" },
  { selector: "f9f92be4", name: "blacklist(address)" },
  { selector: "44337ea1", name: "blacklistAddress(address)" },
  { selector: "0ecb93c0", name: "addBlackList(address)" },
  { selector: "e47d6060", name: "isBlacklisted(address)" },
  { selector: "537df3b6", name: "unblacklist/blacklistToggle" },
  { selector: "8456cb59", name: "pause()" },
  { selector: "69fe0e2d", name: "setFee(uint256)" },
  { selector: "c0246668", name: "excludeFromFees(address,bool)" },
  { selector: "583e0568", name: "setTaxFeePercent(uint256)" },
  { selector: "c876d0b9", name: "setMaxTxAmount(uint256)" },
  { selector: "3659cfe6", name: "upgradeTo(address)" },
  { selector: "4f1ef286", name: "upgradeToAndCall(address,bytes)" },
];

export interface BytecodeAnalysis {
  codeSizeBytes: number;
  dangerousSelectors: string[];
  hasSelfdestructOpcode: boolean;
  hasDelegatecallOpcode: boolean;
}

export function analyzeEvmBytecode(code: Hex): BytecodeAnalysis {
  if (!code || code === "0x") {
    return {
      codeSizeBytes: 0,
      dangerousSelectors: [],
      hasSelfdestructOpcode: false,
      hasDelegatecallOpcode: false,
    };
  }

  const raw = code.slice(2).toLowerCase();
  const bytes = new Uint8Array(raw.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(raw.slice(i * 2, i * 2 + 2), 16);
  }

  let codeEnd = bytes.length;
  if (bytes.length > 4) {
    const metaLen = ((bytes[bytes.length - 2] ?? 0) << 8) | (bytes[bytes.length - 1] ?? 0);
    if (metaLen > 10 && metaLen < 200 && metaLen + 2 < bytes.length) {
      const start = bytes.length - 2 - metaLen;
      if (bytes[start] === 0xa2 || bytes[start] === 0xa1) {
        codeEnd = start;
      }
    }
  }

  const push4Set = new Set<string>();
  let hasSelfdestructOpcode = false;
  let hasDelegatecallOpcode = false;

  for (let i = 0; i < codeEnd; ) {
    const op = bytes[i]!;
    if (op === 0xff) {
      hasSelfdestructOpcode = true;
      i += 1;
    } else if (op === 0xf4) {
      hasDelegatecallOpcode = true;
      i += 1;
    } else if (op === 0x63 && i + 4 < codeEnd) {
      const sel = raw.slice((i + 1) * 2, (i + 5) * 2);
      push4Set.add(sel);
      i += 5;
    } else if (op >= 0x60 && op <= 0x7f) {
      i += 1 + (op - 0x5f);
    } else {
      i += 1;
    }
  }

  const dangerousSelectors: string[] = [];
  for (const s of DANGEROUS_SELECTORS) {
    if (push4Set.has(s.selector)) {
      dangerousSelectors.push(s.name);
    }
  }

  return {
    codeSizeBytes: bytes.length,
    dangerousSelectors,
    hasSelfdestructOpcode,
    hasDelegatecallOpcode,
  };
}

export function decodeRevertData(data?: Hex, fallbackMessage?: string): string {
  if (!data || data === "0x") return fallbackMessage || "Execution reverted (no reason)";
  try {
    const decoded = decodeErrorResult({
      abi: parseAbi(["error Error(string)", "error Panic(uint256)"]),
      data,
    });
    if (decoded.errorName === "Error") return String(decoded.args?.[0] ?? "Reverted");
    if (decoded.errorName === "Panic") return `Panic(0x${BigInt(decoded.args?.[0] ?? 0).toString(16)})`;
  } catch {
    // Custom error selector
  }
  return fallbackMessage ? `${fallbackMessage} (${data.slice(0, 10)})` : `CustomError(${data.slice(0, 10)})`;
}

export function toHexQty(val: string | bigint): Hex {
  const n = typeof val === "bigint" ? val : BigInt(val);
  return `0x${n.toString(16)}` as Hex;
}
