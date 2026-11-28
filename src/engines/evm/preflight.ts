import { decodeFunctionData, encodeFunctionData, parseAbi, type Hex } from "viem";
import { APP_CONFIG, CANONICAL_ASSETS, EVM_CHAINS, type EvmChain } from "../../config.ts";
import { checkEvmThreatIntel } from "../../services/threatIntel.ts";
import {
  computeVerdict,
  type ApprovalChange,
  type AssetDelta,
  type CoverageReport,
  type RiskFlag,
  type TxPreflightResponse,
} from "../../types.ts";
import {
  analyzeEvmBytecode,
  decodeRevertData,
  estimateOpStackL1Fee,
  ethCallRaw,
  ethGetBalance,
  parseEip7702Delegate,
  ethGetCode,
  ethSimulateV1,
  evmRpcCall,
  toHexQty,
  tryDebugTraceCall,
  type CallTraceFrame,
} from "./rpc.ts";

const TOPIC_TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const TOPIC_APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";
const TOPIC_APPROVAL_FOR_ALL = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31";
const TOPIC_PERMIT2_APPROVAL = "0xc6a377bfc4eb120024a8ac08eef205be16b817020812c73223e81d1bdb9708ec";
const NATIVE_ETH_SYNTHETIC_ADDR = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

// Any allowance >= 2^120 is treated as effectively unlimited (catches 2^127, uint160.max, uint256.max)
const UNLIMITED_THRESHOLD = 1n << 120n;

const KNOWN_APPROVAL_ABI = parseAbi([
  "function approve(address spender, uint256 amount)",
  "function increaseAllowance(address spender, uint256 addedValue)",
  "function setApprovalForAll(address operator, bool approved)",
  "function approve(address token, address spender, uint160 amount, uint48 expiration)",
]);

function topicToAddress(topic?: string): string | null {
  if (!topic || topic.length < 66) return null;
  return `0x${topic.slice(26).toLowerCase()}`;
}

function flattenTrace(frame: CallTraceFrame | null, out: CallTraceFrame[] = []): CallTraceFrame[] {
  if (!frame) return out;
  out.push(frame);
  if (frame.calls) {
    for (const child of frame.calls) flattenTrace(child, out);
  }
  return out;
}

export async function runEvmTxPreflight(
  params: {
    chain: EvmChain;
    from: string;
    to: string;
    data: Hex;
    value: string;
    gas?: string;
  },
  internalOpts?: {
    rpcUrlOverride?: string;
    skipExternalThreatIntel?: boolean;
  }
): Promise<TxPreflightResponse> {
  const startedAt = performance.now();
  const cfg = EVM_CHAINS[params.chain];
  const fromLower = params.from.toLowerCase();
  const toLower = params.to.toLowerCase();
  const valueWei = BigInt(params.value || "0");
  const maxGas = params.gas ? BigInt(params.gas) : APP_CONFIG.evmMaxGas;
  const gasCap = maxGas > APP_CONFIG.evmMaxGas ? APP_CONFIG.evmMaxGas : maxGas;

  const riskFlags: RiskFlag[] = [];
  const approvals: ApprovalChange[] = [];
  const checksExecuted: string[] = [];
  const checksSkipped: CoverageReport["checksSkipped"] = [];

  // 1. Static calldata approval decode
  if (params.data && params.data.length >= 10) {
    try {
      const decoded = decodeFunctionData({ abi: KNOWN_APPROVAL_ABI, data: params.data });
      if ((decoded.functionName === "approve" && decoded.args.length === 2) || decoded.functionName === "increaseAllowance") {
        const spender = String(decoded.args[0]).toLowerCase();
        const amount = BigInt(decoded.args[1] as bigint);
        if (amount === 0n) {
          riskFlags.push({
            code: "APPROVAL_REVOCATION",
            severity: "INFO",
            message: `Revoking ERC-20 allowance for spender ${spender}`,
          });
        } else {
          approvals.push({
            standard: "ERC20",
            token: toLower,
            spender,
            amountRaw: amount.toString(),
            isUnlimited: amount >= UNLIMITED_THRESHOLD,
            spenderTrusted: cfg.trustedSpenders.has(spender),
          });
        }
      } else if (decoded.functionName === "setApprovalForAll") {
        const operator = String(decoded.args[0]).toLowerCase();
        const approved = Boolean(decoded.args[1]);
        if (approved) {
          approvals.push({
            standard: "ERC721_ALL",
            token: toLower,
            spender: operator,
            amountRaw: "ALL",
            isUnlimited: true,
            spenderTrusted: cfg.trustedSpenders.has(operator),
          });
        }
      } else if (decoded.functionName === "approve" && decoded.args.length === 4) {
        const token = String(decoded.args[0]).toLowerCase();
        const spender = String(decoded.args[1]).toLowerCase();
        const amount = BigInt(decoded.args[2] as bigint);
        if (amount > 0n) {
          approvals.push({
            standard: "PERMIT2",
            token,
            spender,
            amountRaw: amount.toString(),
            isUnlimited: amount >= UNLIMITED_THRESHOLD,
            spenderTrusted: cfg.trustedSpenders.has(spender),
          });
        }
      }
      checksExecuted.push("evm_calldata_decode");
    } catch {
      // Not a direct approval call
    }
  }

  // 2. Live eth_simulateV1(traceTransfers) + bytecode + threat intel + optional debug_traceCall + fees
  const txCall = {
    from: params.from,
    to: params.to,
    data: params.data,
    value: toHexQty(valueWei),
    gas: toHexQty(gasCap),
  };

  const rpcOverride = internalOpts?.rpcUrlOverride;
  const skipExtIntel = internalOpts?.skipExternalThreatIntel === true;

  const [simResult, targetCode, traceFrame, gasPriceRes, l1FeeWei, targetThreat] = await Promise.all([
    ethSimulateV1(
      params.chain,
      {
        blockStateCalls: [{ calls: [txCall] }],
        traceTransfers: true,
        validation: false,
      },
      rpcOverride
    ),
    ethGetCode(params.chain, params.to, rpcOverride).catch(() => null),
    tryDebugTraceCall(params.chain, txCall, rpcOverride),
    evmRpcCall<Hex>(params.chain, "eth_gasPrice", [], APP_CONFIG.simTimeoutMs, rpcOverride).catch(() => null),
    estimateOpStackL1Fee(params.chain, params.data, rpcOverride),
    skipExtIntel
      ? Promise.resolve({ flags: [] as RiskFlag[], liveChecked: true, liveError: undefined as string | undefined })
      : checkEvmThreatIntel(params.chain, params.to),
  ]);

  checksExecuted.push("evm_eth_simulateV1_traceTransfers");
  if (traceFrame) {
    checksExecuted.push("evm_debug_traceCall");
  } else {
    checksSkipped.push({ check: "evm_debug_traceCall", reason: "Primary/fallback RPC did not expose debug_traceCall" });
  }
  if (targetCode !== null) {
    checksExecuted.push("evm_target_bytecode");
  } else {
    checksSkipped.push({ check: "evm_target_bytecode", reason: "Failed to fetch target contract bytecode" });
  }
  checksExecuted.push("ofac_local_threat_registry");
  if (targetThreat.liveChecked) {
    checksExecuted.push("goplus_address_security");
  } else {
    checksSkipped.push({
      check: "goplus_address_security",
      reason: targetThreat.liveError ?? "GoPlus address security unavailable",
    });
  }
  riskFlags.push(...targetThreat.flags);

  // EIP-7702 awareness. A delegated EOA runs its delegate's code, so:
  //  - a delegated TARGET is judged by the delegate's bytecode and reputation, not the 23-byte designator;
  //  - a delegated SENDER means the wallet itself runs third-party code — critical if that code is a known drainer.
  const senderCode = await ethGetCode(params.chain, params.from, rpcOverride).catch(() => null);
  const senderDelegate = parseEip7702Delegate(senderCode);
  const targetDelegate = parseEip7702Delegate(targetCode);
  let targetDelegateCode: Hex | null = null;
  if (senderDelegate || targetDelegate) {
    const delegates = Array.from(new Set([senderDelegate, targetDelegate].filter((d): d is `0x${string}` => Boolean(d))));
    const [delegateThreats, tCode] = await Promise.all([
      skipExtIntel
        ? Promise.resolve([] as Array<{ flags: RiskFlag[] }>)
        : Promise.all(delegates.map((d) => checkEvmThreatIntel(params.chain, d))),
      targetDelegate ? ethGetCode(params.chain, targetDelegate, rpcOverride).catch(() => null) : Promise.resolve(null),
    ]);
    targetDelegateCode = tCode;
    delegateThreats.forEach((t, i) => {
      for (const f of t.flags) {
        riskFlags.push({ ...f, message: `EIP-7702 delegate ${delegates[i]}: ${f.message}` });
      }
    });
    checksExecuted.push("eip7702_delegate_inspection");
    if (senderDelegate) {
      riskFlags.push({
        code: "SENDER_IS_EIP7702_DELEGATED",
        severity: "INFO",
        message: `Sender is an EOA delegated (EIP-7702) to ${senderDelegate}; that code can act as this wallet`,
        evidence: { delegate: senderDelegate },
      });
    }
    if (targetDelegate) {
      riskFlags.push({
        code: "TARGET_IS_EIP7702_DELEGATED_EOA",
        severity: APP_CONFIG.known7702Delegates.has(targetDelegate.toLowerCase()) ? "INFO" : "LOW",
        message: `Target is an EOA delegated (EIP-7702) to ${targetDelegate}; this call executes that delegate's code`,
        evidence: { delegate: targetDelegate },
      });
    }
  }

  const block = simResult.blocks[0];
  const callRes = block?.calls?.[0];
  const blockNumber = block?.number ? Number(BigInt(block.number)) : undefined;
  const succeeded = callRes?.status === "0x1";
  const gasUsed = callRes?.gasUsed ? BigInt(callRes.gasUsed) : 0n;
  const gasPrice = gasPriceRes?.result
    ? BigInt(gasPriceRes.result)
    : block?.baseFeePerGas
      ? BigInt(block.baseFeePerGas)
      : 0n;
  const totalFeeWei = gasUsed * gasPrice + (l1FeeWei ?? 0n);

  let revertReason: string | undefined;
  if (!succeeded) {
    revertReason = decodeRevertData(callRes?.error?.data ?? callRes?.returnData, callRes?.error?.message);
    riskFlags.push({
      code: "TX_WILL_REVERT",
      severity: "CRITICAL",
      message: `Transaction reverts on live block ${blockNumber ?? "latest"}: ${revertReason}`,
      evidence: { revertReason, gasUsed: gasUsed.toString() },
    });
  }

  // 3. Parse Transfer & Approval logs from eth_simulateV1(traceTransfers=true)
  const deltaMap = new Map<string, bigint>();
  const outflowRecipients = new Set<string>();
  const seenApprovals = new Set<string>(approvals.map((a) => `${a.standard}:${a.token}:${a.spender}`));

  const logs = callRes?.logs ?? [];
  for (const log of logs) {
    const t0 = log.topics[0]?.toLowerCase();
    const logAddr = log.address.toLowerCase();

    if (t0 === TOPIC_TRANSFER && log.topics.length >= 3) {
      const logFrom = topicToAddress(log.topics[1]);
      const logTo = topicToAddress(log.topics[2]);
      const amount =
        log.topics.length === 4 ? 1n : log.data && log.data !== "0x" ? BigInt(log.data.slice(0, 66)) : 0n;
      const assetKey = logAddr === NATIVE_ETH_SYNTHETIC_ADDR ? "NATIVE_ETH" : logAddr;

      if (logFrom === fromLower) {
        deltaMap.set(assetKey, (deltaMap.get(assetKey) ?? 0n) - amount);
        if (logTo && logTo !== fromLower) outflowRecipients.add(logTo);
      }
      if (logTo === fromLower) {
        deltaMap.set(assetKey, (deltaMap.get(assetKey) ?? 0n) + amount);
      }
    } else if (t0 === TOPIC_APPROVAL && log.topics.length >= 3) {
      const owner = topicToAddress(log.topics[1]);
      const spender = topicToAddress(log.topics[2]);
      if (owner === fromLower && spender) {
        const amount = log.data && log.data !== "0x" ? BigInt(log.data.slice(0, 66)) : 0n;
        const key = `ERC20:${logAddr}:${spender}`;
        if (!seenApprovals.has(key) && amount > 0n) {
          seenApprovals.add(key);
          approvals.push({
            standard: "ERC20",
            token: logAddr,
            spender,
            amountRaw: amount.toString(),
            isUnlimited: amount >= UNLIMITED_THRESHOLD,
            spenderTrusted: cfg.trustedSpenders.has(spender),
          });
        }
      }
    } else if (t0 === TOPIC_APPROVAL_FOR_ALL && log.topics.length >= 3) {
      const owner = topicToAddress(log.topics[1]);
      const operator = topicToAddress(log.topics[2]);
      const approved = log.data && log.data !== "0x" ? BigInt(log.data.slice(0, 66)) !== 0n : false;
      if (owner === fromLower && operator && approved) {
        const key = `ERC721_ALL:${logAddr}:${operator}`;
        if (!seenApprovals.has(key)) {
          seenApprovals.add(key);
          approvals.push({
            standard: "ERC721_ALL",
            token: logAddr,
            spender: operator,
            amountRaw: "ALL",
            isUnlimited: true,
            spenderTrusted: cfg.trustedSpenders.has(operator),
          });
        }
      }
    } else if (t0 === TOPIC_PERMIT2_APPROVAL && log.topics.length >= 4) {
      const owner = topicToAddress(log.topics[1]);
      const token = topicToAddress(log.topics[2]);
      const spender = topicToAddress(log.topics[3]);
      if (owner === fromLower && token && spender) {
        const amount = log.data && log.data.length >= 66 ? BigInt(log.data.slice(0, 66)) : 0n;
        const key = `PERMIT2:${token}:${spender}`;
        if (!seenApprovals.has(key) && amount > 0n) {
          seenApprovals.add(key);
          approvals.push({
            standard: "PERMIT2",
            token,
            spender,
            amountRaw: amount.toString(),
            isUnlimited: amount >= UNLIMITED_THRESHOLD,
            spenderTrusted: cfg.trustedSpenders.has(spender),
          });
        }
      }
    }
  }

  if (succeeded && valueWei > 0n && !deltaMap.has("NATIVE_ETH")) {
    deltaMap.set("NATIVE_ETH", -valueWei);
    outflowRecipients.add(toLower);
  }

  const assetDeltas: AssetDelta[] = [];
  for (const [asset, delta] of deltaMap.entries()) {
    if (delta === 0n) continue;
    assetDeltas.push({
      asset,
      symbol: asset === "NATIVE_ETH" ? cfg.nativeSymbol : undefined,
      decimals: asset === "NATIVE_ETH" ? 18 : undefined,
      deltaRaw: delta.toString(),
      direction: delta > 0n ? "IN" : "OUT",
    });
  }

  // 4. Inspect EVERY untrusted approval spender (EOA vs contract + threat intel!) and outflow recipients
  const untrustedSpenders = Array.from(new Set(approvals.filter((a) => !a.spenderTrusted).map((a) => a.spender)));
  const extraThreatTargets = Array.from(
    new Set([...untrustedSpenders, ...Array.from(outflowRecipients)].filter((a) => a !== toLower))
  ).slice(0, 5);

  const [spenderCodes, extraThreats] = await Promise.all([
    Promise.all(
      untrustedSpenders.map(async (s) => [s, await ethGetCode(params.chain, s, rpcOverride).catch(() => null)] as const)
    ),
    skipExtIntel
      ? Promise.resolve([])
      : Promise.all(extraThreatTargets.map((addr) => checkEvmThreatIntel(params.chain, addr))),
  ]);

  const spenderCodeMap = new Map(spenderCodes);
  for (const t of extraThreats) {
    riskFlags.push(...t.flags);
  }

  // Strict Approval Risk Evaluation: NEVER return SAFE for ANY non-zero approval to an untrusted spender
  for (const ap of approvals) {
    if (!ap.spenderTrusted) {
      const code = spenderCodeMap.get(ap.spender);
      const spenderIsContract = code !== null && code !== undefined && code !== "0x" && code.length > 2;
      ap.spenderIsContract = spenderIsContract;

      if (ap.standard === "ERC721_ALL") {
        riskFlags.push({
          code: "UNTRUSTED_APPROVAL_FOR_ALL",
          severity: "CRITICAL",
          message: `Grants setApprovalForAll on ${ap.token} to untrusted operator ${ap.spender}`,
          evidence: { ...ap },
        });
      } else if (ap.isUnlimited) {
        riskFlags.push({
          code: "UNLIMITED_APPROVAL_UNTRUSTED_SPENDER",
          severity: "CRITICAL",
          message: `Grants unlimited ${ap.standard} allowance on ${ap.token} to untrusted spender ${ap.spender}`,
          evidence: { ...ap },
        });
      } else if (!spenderIsContract) {
        // Approving ERC-20 tokens to an EOA (no bytecode) is almost exclusively a phishing/drainer pattern
        riskFlags.push({
          code: "ERC20_APPROVAL_TO_EOA",
          severity: "CRITICAL",
          message: `Grants ${ap.standard} allowance (${ap.amountRaw} raw units) on ${ap.token} to an EOA (${ap.spender}) rather than a verified router contract`,
          evidence: { ...ap },
        });
      } else {
        riskFlags.push({
          code: "APPROVAL_TO_UNTRUSTED_SPENDER",
          severity: "HIGH",
          message: `Grants ${ap.standard} allowance (${ap.amountRaw} raw units) on ${ap.token} to unverified contract ${ap.spender}`,
          evidence: { ...ap },
        });
      }
    } else if (ap.isUnlimited) {
      riskFlags.push({
        code: "UNLIMITED_APPROVAL_KNOWN_ROUTER",
        severity: "LOW",
        message: `Grants unlimited ${ap.standard} allowance to known router ${ap.spender}; prefer exact-amount approval`,
        evidence: { ...ap },
      });
    }
  }

  // Target EOA vs Contract check
  const isTargetContract = targetCode !== null && targetCode !== "0x" && targetCode.length > 2;
  if (targetCode !== null && !isTargetContract && params.data && params.data.length > 2) {
    riskFlags.push({
      code: "CALLDATA_TO_EOA",
      severity: "HIGH",
      message: `Sending contract calldata (${params.data.slice(0, 10)}) to an EOA with no deployed bytecode`,
      evidence: { to: params.to },
    });
  }

  if (isTargetContract && targetCode) {
    // For a delegated EOA, inspect the delegate's bytecode (the designator itself contains no logic)
    const codeInfo = analyzeEvmBytecode(targetDelegate && targetDelegateCode ? targetDelegateCode : targetCode);
    if (codeInfo.hasSelfdestructOpcode) {
      riskFlags.push({
        code: "TARGET_HAS_SELFDESTRUCT",
        severity: "HIGH",
        message: "Target contract contains SELFDESTRUCT opcode",
      });
    }
  }

  if (traceFrame) {
    const frames = flattenTrace(traceFrame);
    const delegateCalls = frames.filter((f) => f.type === "DELEGATECALL");
    const selfDestructs = frames.filter((f) => f.type === "SELFDESTRUCT");
    if (selfDestructs.length > 0) {
      riskFlags.push({
        code: "TRACE_EXECUTED_SELFDESTRUCT",
        severity: "CRITICAL",
        message: "Transaction triggers SELFDESTRUCT during execution",
      });
    }
    const uniqueDelegateTargets = new Set(delegateCalls.map((d) => d.to?.toLowerCase()).filter(Boolean));
    if (uniqueDelegateTargets.size > 1) {
      riskFlags.push({
        code: "MULTI_DELEGATECALL_CHAIN",
        severity: "MEDIUM",
        message: `Execution performs DELEGATECALL across ${uniqueDelegateTargets.size} distinct targets`,
        evidence: { targets: Array.from(uniqueDelegateTargets) },
      });
    }
  }

  const outflows = assetDeltas.filter((d) => d.direction === "OUT");
  const inflows = assetDeltas.filter((d) => d.direction === "IN");
  const isKnownCanonicalTarget =
    cfg.trustedSpenders.has(toLower) || CANONICAL_ASSETS[params.chain].has(toLower);

  // Detect near-total balance drains (>= 80% of an ERC-20 balance transferred out unilaterally)
  // AND unilateral transfers to unverified non-canonical recipients
  if (succeeded && outflows.length > 0 && inflows.length === 0) {
    const nonCanonicalRecipients = Array.from(outflowRecipients).filter(
      (r) => !cfg.trustedSpenders.has(r) && !CANONICAL_ASSETS[params.chain].has(r)
    );
    const erc20Outflows = outflows.filter((o) => o.asset !== "NATIVE_ETH").slice(0, 3);
    const balAbi = parseAbi(["function balanceOf(address) view returns (uint256)"]);

    if (erc20Outflows.length > 0 && nonCanonicalRecipients.length > 0) {
      const preBals = await Promise.all(
        erc20Outflows.map(async (o) => {
          const data = encodeFunctionData({
            abi: balAbi,
            functionName: "balanceOf",
            args: [params.from as `0x${string}`],
          });
          const raw = await ethCallRaw(params.chain, o.asset, data, rpcOverride);
          const bal = raw && raw !== "0x" && raw.length >= 66 ? BigInt(raw.slice(0, 66)) : 0n;
          return { outflow: o, preBal: bal };
        })
      );

      for (const { outflow, preBal } of preBals) {
        const sent = -BigInt(outflow.deltaRaw);
        if (preBal > 0n && sent * 100n >= preBal * 80n) {
          riskFlags.push({
            code: "NEAR_TOTAL_ERC20_DRAIN",
            severity: "HIGH",
            message: `Transaction unilaterally transfers >=80% (${sent.toString()} / ${preBal.toString()} raw units) of ${outflow.asset} to unverified recipient(s) with 0 assets received in return`,
            evidence: {
              token: outflow.asset,
              amountRaw: sent.toString(),
              preBalanceRaw: preBal.toString(),
              recipients: nonCanonicalRecipients,
            },
          });
        }
      }
    }

    // Same heuristic for native ETH: sending >= 80% of the wallet's ETH to an unverified recipient for nothing.
    // (A heuristic only — chunked drains are stopped by the owner's on-chain spend caps, not by this flag.)
    const nativeOutflow = outflows.find((o) => o.asset === "NATIVE_ETH");
    if (nativeOutflow && nonCanonicalRecipients.length > 0) {
      const preNative = await ethGetBalance(params.chain, params.from, rpcOverride);
      const sentNative = -BigInt(nativeOutflow.deltaRaw);
      if (preNative !== null && preNative > 0n && sentNative * 100n >= preNative * 80n) {
        riskFlags.push({
          code: "NEAR_TOTAL_NATIVE_DRAIN",
          severity: "HIGH",
          message: `Transaction unilaterally sends >=80% (${sentNative.toString()} / ${preNative.toString()} wei) of the wallet's native ${cfg.nativeSymbol} to unverified recipient(s) with 0 assets received in return`,
          evidence: {
            amountWei: sentNative.toString(),
            preBalanceWei: preNative.toString(),
            recipients: nonCanonicalRecipients,
          },
        });
      }
    }

    if (isTargetContract && !isKnownCanonicalTarget) {
      const isSimpleTransfer = params.data.startsWith("0xa9059cbb") || params.data.startsWith("0x23b872dd");
      if (!isSimpleTransfer) {
        riskFlags.push({
          code: "UNILATERAL_OUTFLOW_TO_UNKNOWN_CONTRACT",
          severity: "MEDIUM",
          message: `Wallet loses ${outflows.length} asset(s) with 0 assets received in return when calling unverified contract ${params.to}`,
          evidence: { outflows },
        });
      }
    }
  }

  // Coverage is complete if simulation + bytecode ran, AND either target is canonical/known router OR live threat intel succeeded
  const coverage: CoverageReport = {
    complete: targetCode !== null && (isKnownCanonicalTarget || targetThreat.liveChecked),
    checksExecuted,
    checksSkipped,
  };

  const { verdict, riskScore } = computeVerdict(riskFlags, coverage);

  return {
    verdict,
    riskScore,
    vm: "EVM",
    chain: params.chain,
    coverage,
    simulation: {
      succeeded,
      method: traceFrame ? "eth_simulateV1+debug_traceCall" : "eth_simulateV1(traceTransfers)",
      blockNumber,
      gasUsed: gasUsed.toString(),
      l1FeeWei: l1FeeWei !== null ? l1FeeWei.toString() : undefined,
      totalFeeNative: totalFeeWei.toString(),
      revertReason,
      latencyMs: Math.round(performance.now() - startedAt),
    },
    assetDeltas,
    approvals,
    riskFlags,
    simulatedAt: new Date().toISOString(),
    staleAfterMs: params.chain === "base" ? 4000 : 12000,
  };
}
