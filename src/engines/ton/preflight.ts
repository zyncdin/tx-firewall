import { APP_CONFIG } from "../../config.ts";
import {
  computeVerdict,
  type AssetDelta,
  type RiskFlag,
  type TxPreflightResponse,
} from "../../types.ts";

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
    throw new Error(`TonAPI ${path} failed (${res.status}): ${errText.slice(0, 200)}`);
  }
  return (await res.json()) as T;
}

interface TonTraceNode {
  transaction: {
    hash?: string;
    account?: { address: string; name?: string; is_scam?: boolean };
    success: boolean;
    aborted?: boolean;
    destroyed?: boolean;
    total_fees?: number;
    compute_phase?: {
      skipped?: boolean;
      success?: boolean;
      exit_code?: number;
      exit_code_description?: string;
    };
    action_phase?: {
      success?: boolean;
      result_code?: number;
    };
    in_msg?: {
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

interface WalkStats {
  totalNodes: number;
  totalFeesNano: bigint;
  rootFailed: boolean;
  childFailures: Array<{ address: string; exitCode?: number; desc?: string; bounced?: boolean }>;
  scamAccountsTouched: string[];
  destroyedAccounts: string[];
}

function walkTonTrace(node: TonTraceNode, depth: number, stats: WalkStats): void {
  stats.totalNodes += 1;
  const tx = node.transaction;
  stats.totalFeesNano += BigInt(tx.total_fees ?? 0);

  if (tx.account?.is_scam) {
    stats.scamAccountsTouched.push(tx.account.address);
  }
  if (tx.destroyed && tx.account?.address) {
    stats.destroyedAccounts.push(tx.account.address);
  }

  const computeExit = tx.compute_phase?.exit_code;
  const failed =
    tx.success === false ||
    tx.aborted === true ||
    tx.compute_phase?.success === false ||
    tx.action_phase?.success === false ||
    (typeof computeExit === "number" && computeExit !== 0 && computeExit !== 1);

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

  const qs = params.ignoreSignatureCheck ? "?ignore_signature_check=true" : "";
  const [traceRes, eventRes] = await Promise.all([
    tonApiFetch<TonTraceNode>(`/v2/traces/emulate${qs}`, {
      method: "POST",
      body: { boc: params.bocBase64 },
    }),
    tonApiFetch<TonEventEmulation>(`/v2/events/emulate${qs}`, {
      method: "POST",
      body: { boc: params.bocBase64 },
    }).catch(() => null),
  ]);

  const stats: WalkStats = {
    totalNodes: 0,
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
      message: `TON async message tree has ${stats.childFailures.length} failed/bounced child transaction(s) — parent tx will burn gas while downstream execution fails`,
      evidence: { childFailures: stats.childFailures.slice(0, 5) },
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

  // Extract net TON & Jetton deltas from value_flow for sender (or root wallet)
  const rootAddr = (params.sender ?? traceRes.transaction.account?.address ?? "").toLowerCase();
  if (eventRes?.value_flow) {
    const matchFlow =
      eventRes.value_flow.find((vf) => vf.account.address.toLowerCase() === rootAddr) ??
      eventRes.value_flow[0];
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
    }
  }

  const { verdict, riskScore } = computeVerdict(riskFlags);

  return {
    verdict,
    riskScore,
    vm: "TVM",
    chain: "ton",
    simulation: {
      succeeded,
      method: "tonapi:traces/emulate",
      gasUsed: String(stats.totalNodes),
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
