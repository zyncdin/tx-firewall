import { Address } from "@ton/core";
import { APP_CONFIG } from "../../config.ts";
import {
  computeVerdict,
  type AssetDelta,
  type CoverageReport,
  type RiskFlag,
  type TxPreflightResponse,
} from "../../types.ts";

export function normalizeTonRawAddress(input: string): string | null {
  try {
    return Address.parse(input).toRawString().toLowerCase();
  } catch {
    return null;
  }
}

export class TonApiHttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly path: string,
    public readonly bodyText: string
  ) {
    super(`TonAPI ${path} failed (${status}): ${bodyText.slice(0, 200)}`);
    this.name = "TonApiHttpError";
  }
}

export async function tonApiFetch<T>(
  path: string,
  options: { method?: "GET" | "POST"; body?: unknown; timeoutMs?: number } = {}
): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Content-Type": "application/json",
  };
  if (APP_CONFIG.tonApiKey) {
    headers.Authorization = `Bearer ${APP_CONFIG.tonApiKey}`;
  }

  const res = await fetch(`${APP_CONFIG.tonApiUrl}${path}`, {
    method: options.method ?? "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    signal: AbortSignal.timeout(options.timeoutMs ?? APP_CONFIG.simTimeoutMs),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new TonApiHttpError(res.status, path, errText);
  }
  return (await res.json()) as T;
}

export interface TonTraceNode {
  transaction: {
    hash?: string;
    account?: { address: string; name?: string; is_scam?: boolean };
    success: boolean;
    aborted?: boolean;
    destroyed?: boolean;
    total_fees?: number;
    compute_phase?: {
      skipped?: boolean;
      /** e.g. "cskip_no_state" when the destination account has no code yet */
      skip_reason?: string;
      success?: boolean;
      gas_used?: number;
      exit_code?: number;
      exit_code_description?: string;
    };
    action_phase?: {
      success?: boolean;
      result_code?: number;
    };
    in_msg?: {
      /** Bounce flag requested by the sender (true = return the funds if the destination cannot process them) */
      bounce?: boolean;
      /** True when this message IS a bounce coming back */
      bounced?: boolean;
      value?: number;
      op_code?: string;
      decoded_op_name?: string;
      source?: { address: string; is_scam?: boolean };
      destination?: { address: string; is_scam?: boolean };
    };
  };
  children?: TonTraceNode[];
}

interface TonEventEmulation {
  is_scam?: boolean;
  actions?: Array<{
    type: string;
    status: string;
    simple_preview?: { description?: string; value?: string };
  }>;
  value_flow?: Array<{
    account: { address: string; name?: string; is_scam?: boolean };
    ton: number;
    fees: number;
    jettons?: Array<{
      account: { address: string };
      jetton: { address: string; symbol?: string; decimals?: number };
      quantity: number;
    }>;
  }>;
}

export interface WalkStats {
  totalNodes: number;
  /** Accounts with no contract yet that were simply credited by a non-bounceable message (not a failure) */
  creditedUninitAccounts: string[];
  totalComputeGas: bigint;
  totalFeesNano: bigint;
  rootFailed: boolean;
  childFailures: Array<{ address: string; exitCode?: number; desc?: string; bounced?: boolean }>;
  scamAccountsTouched: string[];
  destroyedAccounts: string[];
}

export function walkTonTrace(node: TonTraceNode, depth: number, stats: WalkStats): void {
  stats.totalNodes += 1;
  const tx = node.transaction;
  stats.totalFeesNano += BigInt(tx.total_fees ?? 0);
  stats.totalComputeGas += BigInt(tx.compute_phase?.gas_used ?? 0);

  if (tx.account?.is_scam) {
    stats.scamAccountsTouched.push(tx.account.address);
  }
  if (tx.destroyed && tx.account?.address) {
    stats.destroyedAccounts.push(tx.account.address);
  }

  // A non-bounceable message to an account with no code yet is simply CREDITED: the compute phase is skipped
  // ("cskip_no_state") and the transaction is marked aborted, but nothing failed — this is what every first payment
  // to a brand-new wallet looks like. Only the bounceable variant is a failure (the funds come back, minus fees).
  const creditedToUninit =
    depth > 0 &&
    tx.success !== false &&
    tx.aborted === true &&
    tx.compute_phase?.skipped === true &&
    tx.compute_phase?.skip_reason === "cskip_no_state" &&
    tx.in_msg?.bounce === false &&
    tx.in_msg?.bounced !== true;
  if (creditedToUninit && tx.account?.address) {
    stats.creditedUninitAccounts.push(tx.account.address);
  }

  const computeExit = tx.compute_phase?.exit_code;
  const failed =
    !creditedToUninit &&
    (tx.success === false ||
      tx.aborted === true ||
      tx.compute_phase?.success === false ||
      tx.action_phase?.success === false ||
      (typeof computeExit === "number" && computeExit !== 0 && computeExit !== 1));

  if (failed) {
    if (depth === 0) {
      stats.rootFailed = true;
    } else {
      stats.childFailures.push({
        address: tx.account?.address ?? "unknown",
        exitCode: computeExit,
        desc: tx.compute_phase?.exit_code_description,
        bounced: tx.in_msg?.bounced,
      });
    }
  }

  if (node.children) {
    for (const child of node.children) {
      walkTonTrace(child, depth + 1, stats);
    }
  }
}

export async function runTonTxPreflight(params: {
  bocBase64: string;
  sender?: string;
  ignoreSignatureCheck: boolean;
}): Promise<TxPreflightResponse> {
  const startedAt = performance.now();
  const riskFlags: RiskFlag[] = [];
  const assetDeltas: AssetDelta[] = [];
  const checksExecuted: string[] = [];
  const checksSkipped: CoverageReport["checksSkipped"] = [];

  // Validate & normalize optional friendly/raw sender address up front via @ton/core
  let normalizedSender: string | null = null;
  if (params.sender) {
    normalizedSender = normalizeTonRawAddress(params.sender);
    if (!normalizedSender) {
      throw new Error(`Invalid TON sender address: ${params.sender}`);
    }
  }

  const qs = params.ignoreSignatureCheck ? "?ignore_signature_check=true" : "";
  let traceRes: TonTraceNode;
  let eventRes: TonEventEmulation | null = null;

  try {
    [traceRes, eventRes] = await Promise.all([
      tonApiFetch<TonTraceNode>(`/v2/traces/emulate${qs}`, {
        method: "POST",
        body: { boc: params.bocBase64 },
      }),
      tonApiFetch<TonEventEmulation>(`/v2/events/emulate${qs}`, {
        method: "POST",
        body: { boc: params.bocBase64 },
      }).catch(() => null),
    ]);
  } catch (err) {
    // TonAPI returns HTTP 406 (or 400) with {"error":"emulator: ..."} when TVM rejects an external message
    if (err instanceof TonApiHttpError && (err.status === 406 || err.status === 400) && /emulator:/i.test(err.bodyText)) {
      let emuMsg = err.bodyText;
      try {
        const parsed = JSON.parse(err.bodyText) as { error?: string };
        if (parsed.error) emuMsg = parsed.error;
      } catch {
        // keep raw text
      }
      const exitMatch = emuMsg.match(/exit code\s+(-?\d+)/i);
      const exitCode = exitMatch?.[1] ? Number(exitMatch[1]) : undefined;
      riskFlags.push({
        code: "TON_EXTERNAL_MSG_REJECTED",
        severity: "CRITICAL",
        message: `TVM emulator rejected external message: ${emuMsg}`,
        evidence: { exitCode, httpStatus: err.status },
      });
      const coverage: CoverageReport = {
        complete: true,
        checksExecuted: ["tonapi_traces_emulate"],
        checksSkipped: [],
      };
      const { verdict, riskScore } = computeVerdict(riskFlags, coverage);
      return {
        verdict,
        riskScore,
        vm: "TVM",
        chain: "ton",
        coverage,
        simulation: {
          succeeded: false,
          method: "tonapi:traces/emulate",
          gasUsed: "0",
          traceNodeCount: 0,
          totalFeeNative: "0",
          revertReason: emuMsg,
          childFailures: 0,
          latencyMs: Math.round(performance.now() - startedAt),
        },
        assetDeltas: [],
        approvals: [],
        riskFlags,
        simulatedAt: new Date().toISOString(),
        staleAfterMs: 10000,
      };
    }
    throw err;
  }

  checksExecuted.push("tonapi_traces_emulate", "tonapi_scam_reputation");
  if (eventRes) {
    checksExecuted.push("tonapi_events_value_flow");
  } else {
    checksSkipped.push({
      check: "tonapi_events_value_flow",
      reason: "TonAPI /v2/events/emulate did not return value_flow deltas",
    });
  }

  const stats: WalkStats = {
    totalNodes: 0,
    creditedUninitAccounts: [],
    totalComputeGas: 0n,
    totalFeesNano: 0n,
    rootFailed: false,
    childFailures: [],
    scamAccountsTouched: [],
    destroyedAccounts: [],
  };
  walkTonTrace(traceRes, 0, stats);

  const succeeded = !stats.rootFailed && stats.childFailures.length === 0;
  let revertReason: string | undefined;

  if (stats.rootFailed) {
    const ec = traceRes.transaction.compute_phase?.exit_code;
    revertReason = `Root TVM tx failed (exit_code=${ec ?? "unknown"}: ${traceRes.transaction.compute_phase?.exit_code_description ?? "aborted"})`;
    riskFlags.push({
      code: "TON_ROOT_TX_FAILED",
      severity: "CRITICAL",
      message: revertReason,
      evidence: { exitCode: ec },
    });
  }

  if (stats.childFailures.length > 0) {
    const first = stats.childFailures[0]!;
    revertReason =
      revertReason ??
      `${stats.childFailures.length} downstream async TVM message(s) failed/bounced (first exit_code=${first.exitCode ?? "unknown"} on ${first.address})`;
    riskFlags.push({
      code: "TON_ASYNC_CHILD_FAILURE",
      severity: "CRITICAL",
      message: `TON async message tree has ${stats.childFailures.length} failed/bounced child transaction(s) — parent tx burns gas while downstream execution fails`,
      evidence: { childFailures: stats.childFailures.slice(0, 5) },
    });
  }

  if (stats.creditedUninitAccounts.length > 0) {
    riskFlags.push({
      code: "TON_TRANSFER_TO_UNINITIALIZED_ACCOUNT",
      severity: "LOW",
      message: `Sends value to ${stats.creditedUninitAccounts.length} address(es) with no contract deployed yet. Normal for a first payment to a new wallet — but a mistyped address looks exactly the same, so double-check the recipient.`,
      evidence: { accounts: Array.from(new Set(stats.creditedUninitAccounts)) },
    });
  }

  if (stats.scamAccountsTouched.length > 0 || eventRes?.is_scam) {
    riskFlags.push({
      code: "TON_SCAM_CONTRACT_INTERACTION",
      severity: "CRITICAL",
      message: "Emulated TVM trace interacts with an address flagged as SCAM on TON",
      evidence: { scamAccounts: Array.from(new Set(stats.scamAccountsTouched)) },
    });
  }

  if (stats.destroyedAccounts.length > 0) {
    riskFlags.push({
      code: "TON_CONTRACT_DESTROYED",
      severity: "HIGH",
      message: `Trace destroys ${stats.destroyedAccounts.length} contract account(s)`,
      evidence: { destroyedAccounts: stats.destroyedAccounts },
    });
  }

  // Exact normalized raw-address match in value_flow — NEVER silently substitute an unrelated account!
  const targetRawAddr =
    normalizedSender ??
    (traceRes.transaction.account?.address
      ? normalizeTonRawAddress(traceRes.transaction.account.address) ??
        traceRes.transaction.account.address.toLowerCase()
      : null);

  if (eventRes?.value_flow && targetRawAddr) {
    const matchFlow = eventRes.value_flow.find((vf) => {
      const vfRaw = normalizeTonRawAddress(vf.account.address) ?? vf.account.address.toLowerCase();
      return vfRaw === targetRawAddr;
    });

    if (matchFlow) {
      if (matchFlow.ton !== 0) {
        assetDeltas.push({
          asset: "NATIVE_TON",
          symbol: "TON",
          decimals: 9,
          deltaRaw: String(matchFlow.ton),
          direction: matchFlow.ton > 0 ? "IN" : "OUT",
        });
      }
      for (const jf of matchFlow.jettons ?? []) {
        if (jf.quantity !== 0) {
          assetDeltas.push({
            asset: jf.jetton.address,
            symbol: jf.jetton.symbol,
            decimals: jf.jetton.decimals,
            deltaRaw: String(jf.quantity),
            direction: jf.quantity > 0 ? "IN" : "OUT",
          });
        }
      }
    } else if (normalizedSender) {
      riskFlags.push({
        code: "TON_SENDER_NOT_IN_VALUE_FLOW",
        severity: "INFO",
        message: `Provided sender (${params.sender}) did not appear in emulated value_flow`,
      });
    }
  }

  const coverage: CoverageReport = {
    complete: Boolean(eventRes),
    checksExecuted,
    checksSkipped,
  };

  const { verdict, riskScore } = computeVerdict(riskFlags, coverage);

  return {
    verdict,
    riskScore,
    vm: "TVM",
    chain: "ton",
    coverage,
    simulation: {
      succeeded,
      method: "tonapi:traces/emulate+events/emulate",
      gasUsed: stats.totalComputeGas.toString(),
      traceNodeCount: stats.totalNodes,
      totalFeeNative: stats.totalFeesNano.toString(),
      revertReason,
      childFailures: stats.childFailures.length,
      latencyMs: Math.round(performance.now() - startedAt),
    },
    assetDeltas,
    approvals: [],
    riskFlags,
    simulatedAt: new Date().toISOString(),
    staleAfterMs: 10000,
  };
}
