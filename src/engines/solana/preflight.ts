import { APP_CONFIG } from "../../config.ts";
import {
  computeVerdict,
  type ApprovalChange,
  type AssetDelta,
  type RiskFlag,
  type TxPreflightResponse,
} from "../../types.ts";

interface SolanaRpcResponse<T> {
  jsonrpc: string;
  id: number;
  result?: T;
  error?: { code: number; message: string; data?: unknown };
}

let solRpcId = 1;

export async function solanaRpcCall<T>(
  method: string,
  params: unknown[],
  timeoutMs = APP_CONFIG.simTimeoutMs
): Promise<{ result: T; rpcUrl: string }> {
  let lastError: Error | null = null;
  for (const rpcUrl of APP_CONFIG.solanaRpcs) {
    try {
      const res = await fetch(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: solRpcId++, method, params }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) {
        lastError = new Error(`HTTP ${res.status} from ${rpcUrl}`);
        continue;
      }
      const json = (await res.json()) as SolanaRpcResponse<T>;
      if (json.error) {
        lastError = new Error(json.error.message || `Solana RPC error ${json.error.code}`);
        if (json.error.code === 429 || /rate|limit|too many/i.test(json.error.message)) continue;
        throw lastError;
      }
      if (json.result === undefined) {
        lastError = new Error(`Empty result from ${rpcUrl}`);
        continue;
      }
      return { result: json.result, rpcUrl };
    } catch (err) {
      lastError = err instanceof Error ? err : new Error(String(err));
    }
  }
  throw lastError ?? new Error(`All Solana RPCs failed for ${method}`);
}

interface SimulateTxRpcResult {
  context: { slot: number };
  value: {
    err: unknown;
    logs: string[] | null;
    unitsConsumed?: number;
    accounts?: Array<{ lamports: number; owner: string; data?: unknown } | null> | null;
    returnData?: { programId: string; data: [string, string] } | null;
  };
}

export async function runSolanaTxPreflight(params: {
  transactionBase64: string;
  signer?: string;
}): Promise<TxPreflightResponse> {
  const startedAt = performance.now();
  const riskFlags: RiskFlag[] = [];
  const assetDeltas: AssetDelta[] = [];
  const approvals: ApprovalChange[] = [];

  const simConfig: Record<string, unknown> = {
    encoding: "base64",
    sigVerify: false,
    replaceRecentBlockhash: true,
    commitment: "confirmed",
  };
  if (params.signer) {
    simConfig.accounts = {
      encoding: "jsonParsed",
      addresses: [params.signer],
    };
  }

  const [preBalRes, simRes] = await Promise.all([
    params.signer
      ? solanaRpcCall<{ value: number }>("getBalance", [params.signer, { commitment: "confirmed" }]).catch(() => null)
      : Promise.resolve(null),
    solanaRpcCall<SimulateTxRpcResult>("simulateTransaction", [params.transactionBase64, simConfig]),
  ]);

  const sim = simRes.result.value;
  const slot = simRes.result.context.slot;
  const succeeded = sim.err === null;
  const logs = sim.logs ?? [];
  const unitsConsumed = sim.unitsConsumed ?? 0;

  if (!succeeded) {
    riskFlags.push({
      code: "TX_WILL_REVERT",
      severity: "CRITICAL",
      message: `Solana transaction simulation failed at slot ${slot}: ${JSON.stringify(sim.err)}`,
      evidence: { err: sim.err, tailLogs: logs.slice(-5) },
    });
  }

  // Exact SOL lamport delta when signer account is inspected
  if (params.signer && preBalRes && sim.accounts?.[0]) {
    const preLamports = BigInt(preBalRes.result.value);
    const postLamports = BigInt(sim.accounts[0].lamports);
    const delta = postLamports - preLamports;
    if (delta !== 0n) {
      assetDeltas.push({
        asset: "NATIVE_SOL",
        symbol: "SOL",
        decimals: 9,
        deltaRaw: delta.toString(),
        direction: delta > 0n ? "IN" : "OUT",
      });
      // Flag draining > 90% of signer's SOL balance in one tx
      if (preLamports > 10_000_000n && delta < 0n && -delta * 100n >= preLamports * 90n) {
        riskFlags.push({
          code: "NEAR_TOTAL_SOL_DRAIN",
          severity: "CRITICAL",
          message: `Transaction drains >=90% of signer's SOL balance (${(-delta).toString()} / ${preLamports.toString()} lamports)`,
          evidence: { preLamports: preLamports.toString(), postLamports: postLamports.toString() },
        });
      }
    }
  }

  // Inspect execution logs for high-risk Solana instructions (drainer patterns)
  for (const line of logs) {
    if (/Instruction:\s*SetAuthority\b/i.test(line)) {
      approvals.push({
        standard: "SOLANA_AUTHORITY",
        token: "SPL_ACCOUNT",
        spender: "UNKNOWN_NEW_AUTHORITY",
        amountRaw: "FULL_OWNERSHIP",
        isUnlimited: true,
        spenderTrusted: false,
      });
      riskFlags.push({
        code: "SOLANA_SET_AUTHORITY_DETECTED",
        severity: "CRITICAL",
        message: "Transaction invokes SetAuthority — common Solana wallet/token-account drainer vector",
        evidence: { log: line },
      });
    } else if (/Instruction:\s*Assign\b/i.test(line)) {
      riskFlags.push({
        code: "SOLANA_ACCOUNT_ASSIGN_DETECTED",
        severity: "CRITICAL",
        message: "Transaction invokes SystemProgram::Assign (reassigns account owner program)",
        evidence: { log: line },
      });
    } else if (/Instruction:\s*Approve(Checked)?\b/i.test(line)) {
      approvals.push({
        standard: "SPL_DELEGATE",
        token: "SPL_TOKEN",
        spender: "DELEGATE_IN_TX",
        amountRaw: "DELEGATED",
        isUnlimited: false,
        spenderTrusted: false,
      });
      riskFlags.push({
        code: "SPL_TOKEN_DELEGATE_APPROVAL",
        severity: "HIGH",
        message: "Transaction delegates SPL token spending authority via Approve/ApproveChecked",
        evidence: { log: line },
      });
    } else if (/Instruction:\s*CloseAccount\b/i.test(line)) {
      riskFlags.push({
        code: "SOLANA_CLOSE_ACCOUNT",
        severity: "LOW",
        message: "Transaction closes a token account and sweeps its rent lamports",
        evidence: { log: line },
      });
    }
  }

  // Base fee on Solana is 5,000 lamports per signature (priority fee depends on ComputeBudget ix)
  const { verdict, riskScore } = computeVerdict(riskFlags);

  return {
    verdict,
    riskScore,
    vm: "SVM",
    chain: "solana",
    simulation: {
      succeeded,
      method: "solana:simulateTransaction",
      blockNumber: slot,
      gasUsed: String(unitsConsumed),
      totalFeeNative: "5000",
      revertReason: succeeded ? undefined : JSON.stringify(sim.err),
      latencyMs: Math.round(performance.now() - startedAt),
    },
    assetDeltas,
    approvals,
    riskFlags,
    simulatedAt: new Date().toISOString(),
    staleAfterMs: 4000,
  };
}
