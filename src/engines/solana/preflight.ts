import { AddressLookupTableAccount, VersionedTransaction } from "@solana/web3.js";
import { APP_CONFIG } from "../../config.ts";
import { redactUpstreamUrls } from "../evm/rpc.ts";
import { checkSolanaThreatIntel } from "../../services/threatIntel.ts";
import {
  computeVerdict,
  type ApprovalChange,
  type AssetDelta,
  type CoverageReport,
  type RiskFlag,
  type TxPreflightResponse,
} from "../../types.ts";

const SYSTEM_PROGRAM = "11111111111111111111111111111111";
const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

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
  const attempts = [...APP_CONFIG.solanaRpcs, APP_CONFIG.solanaRpcs[0]!].filter(Boolean);

  for (const rpcUrl of attempts) {
    try {
      const res = await fetch(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Connection: "close" },
        body: JSON.stringify({ jsonrpc: "2.0", id: solRpcId++, method, params }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) {
        lastError = new Error(`Upstream Solana RPC returned HTTP ${res.status} for ${method}`);
        continue;
      }
      const json = (await res.json()) as SolanaRpcResponse<T>;
      if (json.error) {
        lastError = new Error(redactUpstreamUrls(json.error.message || `Solana RPC error ${json.error.code}`));
        if (json.error.code === 429 || /rate|limit|too many|timeout/i.test(json.error.message)) continue;
        throw lastError;
      }
      if (json.result === undefined) {
        lastError = new Error(`Upstream Solana RPC returned empty result for ${method}`);
        continue;
      }
      return { result: json.result, rpcUrl };
    } catch (err) {
      lastError = new Error(redactUpstreamUrls(err instanceof Error ? err.message : String(err)));
    }
  }
  throw lastError ?? new Error(`All upstream Solana RPCs failed for ${method}`);
}

export interface ParsedAccountEntry {
  lamports: number;
  owner: string;
  data?:
    | {
        program?: string;
        parsed?: {
          type?: string;
          info?: {
            mint?: string;
            owner?: string;
            tokenAmount?: { amount: string; decimals: number };
            delegate?: string;
            delegatedAmount?: { amount: string };
          };
        };
      }
    | [string, string];
}

interface SimulateTxRpcResult {
  context: { slot: number };
  value: {
    err: unknown;
    logs: string[] | null;
    unitsConsumed?: number;
    accounts?: Array<ParsedAccountEntry | null> | null;
  };
}

function readU64LE(data: Uint8Array, offset: number): bigint {
  if (data.length < offset + 8) return 0n;
  const view = new DataView(data.buffer, data.byteOffset + offset, 8);
  return view.getBigUint64(0, true);
}

function readU32LE(data: Uint8Array, offset: number): number {
  if (data.length < offset + 4) return 0;
  const view = new DataView(data.buffer, data.byteOffset + offset, 4);
  return view.getUint32(0, true);
}

/**
 * Ownership and delegation changes read from account STATE (before vs after simulation), not from instructions or
 * logs. Top-level instruction decoding misses anything done through a nested program call (CPI), and the System
 * Program logs nothing for Assign. State does not lie: if the simulated transaction leaves the signer's wallet owned
 * by another program, or one of the signer's token accounts with a different authority or a new delegate, it shows
 * up here however it was done.
 */
export function detectSolanaStateChanges(params: {
  signer: string;
  addresses: string[];
  pre: Array<ParsedAccountEntry | null>;
  post: Array<ParsedAccountEntry | null>;
  alreadyFlagged: ReadonlySet<string>;
}): RiskFlag[] {
  const { signer, addresses, pre, post, alreadyFlagged } = params;
  const flags: RiskFlag[] = [];
  const tokenInfo = (acct: ParsedAccountEntry | null | undefined) => {
    if (!acct || !acct.data || Array.isArray(acct.data) || acct.data.parsed?.type !== "account") return null;
    return acct.data.parsed.info ?? null;
  };

  for (let i = 0; i < addresses.length; i++) {
    const address = addresses[i]!;
    const before = pre[i];
    const after = post[i];
    if (!before || !after) continue; // created or closed accounts are covered by the balance diff

    // Wallet handed to another program (SystemProgram::Assign, directly or via CPI)
    if (
      address === signer &&
      before.owner === SYSTEM_PROGRAM &&
      after.owner !== SYSTEM_PROGRAM &&
      !alreadyFlagged.has("SOLANA_ACCOUNT_ASSIGN_DETECTED")
    ) {
      flags.push({
        code: "SOLANA_WALLET_OWNER_PROGRAM_CHANGED",
        severity: "CRITICAL",
        message: `After this transaction the signer's wallet is owned by program ${after.owner} instead of the System Program — the wallet is handed to that program`,
        evidence: { address, previousOwnerProgram: before.owner, newOwnerProgram: after.owner },
      });
    }

    const tokBefore = tokenInfo(before);
    const tokAfter = tokenInfo(after);
    if (!tokBefore || !tokAfter || tokBefore.owner !== signer) continue;

    // Token account authority moved away from the signer (SetAuthority, directly or via CPI)
    if (tokAfter.owner && tokAfter.owner !== signer && !alreadyFlagged.has("SOLANA_SET_AUTHORITY_DETECTED")) {
      flags.push({
        code: "SOLANA_TOKEN_ACCOUNT_AUTHORITY_CHANGED",
        severity: "CRITICAL",
        message: `After this transaction the signer's token account ${address} is controlled by ${tokAfter.owner}`,
        evidence: { tokenAccount: address, mint: tokAfter.mint, newAuthority: tokAfter.owner },
      });
    }

    // A delegate that was not there before (Approve via CPI)
    if (
      tokAfter.delegate &&
      tokAfter.delegate !== tokBefore.delegate &&
      !alreadyFlagged.has("SPL_TOKEN_DELEGATE_APPROVAL")
    ) {
      flags.push({
        code: "SOLANA_TOKEN_DELEGATE_SET",
        severity: "HIGH",
        message: `After this transaction ${tokAfter.delegate} can spend from the signer's token account ${address}${tokAfter.delegatedAmount?.amount ? ` (up to ${tokAfter.delegatedAmount.amount} raw units)` : ""}`,
        evidence: { tokenAccount: address, mint: tokAfter.mint, delegate: tokAfter.delegate, delegatedAmountRaw: tokAfter.delegatedAmount?.amount ?? null },
      });
    }
  }
  return flags;
}

function extractSplTokenBalance(acct: ParsedAccountEntry | null | undefined): {
  mint: string;
  owner: string;
  amount: bigint;
  decimals: number;
} | null {
  if (!acct || !acct.data || Array.isArray(acct.data)) return null;
  if (acct.data.parsed?.type !== "account") return null;
  const info = acct.data.parsed.info;
  if (!info?.mint || !info?.owner || !info?.tokenAmount?.amount) return null;
  return {
    mint: info.mint,
    owner: info.owner,
    amount: BigInt(info.tokenAmount.amount),
    decimals: info.tokenAmount.decimals,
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
  const checksExecuted: string[] = [];
  const checksSkipped: CoverageReport["checksSkipped"] = [];

  // 1. Deserialize raw transaction binary via @solana/web3.js
  let tx: VersionedTransaction;
  try {
    tx = VersionedTransaction.deserialize(Buffer.from(params.transactionBase64, "base64"));
    checksExecuted.push("solana_tx_binary_decode");
  } catch (err) {
    throw new Error(
      `Invalid Solana transactionBase64: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  const staticKeys: string[] = tx.message.staticAccountKeys.map((k) => String(k.toBase58()));
  let allKeys: string[] = [...staticKeys];
  let altUnresolved = false;

  // Resolve Versioned v0 Address Lookup Tables on-chain so Jupiter/Raydium swaps have full key & balance coverage
  const lookups =
    "addressTableLookups" in tx.message && Array.isArray(tx.message.addressTableLookups)
      ? tx.message.addressTableLookups
      : [];
  if (lookups.length > 0) {
    try {
      const tableAddresses = lookups.map((l) => l.accountKey.toBase58());
      const tableRes = await solanaRpcCall<{ value: Array<{ data: [string, string] } | null> }>(
        "getMultipleAccounts",
        [tableAddresses, { encoding: "base64", commitment: "confirmed" }]
      );
      const writableKeys: string[] = [];
      const readonlyKeys: string[] = [];
      let allTablesFound = true;

      for (let i = 0; i < lookups.length; i++) {
        const rawEntry = tableRes.result.value[i];
        const b64 = rawEntry?.data?.[0];
        if (!b64) {
          allTablesFound = false;
          break;
        }
        const state = AddressLookupTableAccount.deserialize(Buffer.from(b64, "base64"));
        for (const idx of lookups[i]!.writableIndexes) {
          const pk = state.addresses[idx];
          if (pk) writableKeys.push(pk.toBase58());
          else allTablesFound = false;
        }
        for (const idx of lookups[i]!.readonlyIndexes) {
          const pk = state.addresses[idx];
          if (pk) readonlyKeys.push(pk.toBase58());
          else allTablesFound = false;
        }
      }

      if (allTablesFound) {
        allKeys = [...staticKeys, ...writableKeys, ...readonlyKeys];
        checksExecuted.push("solana_alt_account_resolution");
      } else {
        altUnresolved = true;
        checksSkipped.push({
          check: "solana_alt_account_resolution",
          reason: "One or more Address Lookup Table accounts or indexes could not be resolved on-chain",
        });
      }
    } catch {
      altUnresolved = true;
      checksSkipped.push({
        check: "solana_alt_account_resolution",
        reason: "Failed to fetch Address Lookup Table accounts from Solana RPC",
      });
    }
  }

  const signer = params.signer ?? allKeys[0];
  const inspectedAddresses = Array.from(new Set([...(signer ? [signer] : []), ...allKeys])).slice(0, 64);
  const counterpartyAddresses = new Set<string>();

  // 2. Binary instruction inspection (immune to log truncation / fake log spoofing)
  const compiledIxs = tx.message.compiledInstructions;
  for (const ix of compiledIxs) {
    const programId = allKeys[ix.programIdIndex];
    const data = ix.data;
    if (!programId || data.length === 0) continue;

    if (programId === SYSTEM_PROGRAM && data.length >= 4) {
      const discriminator = readU32LE(data, 0);
      if (discriminator === 1 || discriminator === 8) {
        // Assign / AssignWithSeed
        riskFlags.push({
          code: "SOLANA_ACCOUNT_ASSIGN_DETECTED",
          severity: "CRITICAL",
          message: "Transaction invokes SystemProgram::Assign (reassigns wallet/account owner program)",
        });
      } else if (discriminator === 2 && data.length >= 12) {
        // SystemProgram::Transfer
        const destIdx = ix.accountKeyIndexes[1];
        const dest = destIdx !== undefined ? allKeys[destIdx] : undefined;
        if (dest && dest !== signer) counterpartyAddresses.add(dest);
      }
    } else if (programId === TOKEN_PROGRAM || programId === TOKEN_2022_PROGRAM) {
      const opcode = data[0]!;
      const std = programId === TOKEN_2022_PROGRAM ? "TOKEN-2022" : "SPL";

      if (opcode === 6) {
        // SetAuthority (authorityType at data[1])
        const targetAcct = ix.accountKeyIndexes[0] !== undefined ? allKeys[ix.accountKeyIndexes[0]!] : "unknown";
        approvals.push({
          standard: "SOLANA_AUTHORITY",
          token: targetAcct ?? "SPL_ACCOUNT",
          spender: "NEW_AUTHORITY_IN_IX",
          amountRaw: "FULL_OWNERSHIP",
          isUnlimited: true,
          spenderTrusted: false,
        });
        riskFlags.push({
          code: "SOLANA_SET_AUTHORITY_DETECTED",
          severity: "CRITICAL",
          message: `Transaction invokes ${std}::SetAuthority on ${targetAcct} — classic Solana wallet/token-account hijack`,
          evidence: { programId, targetAccount: targetAcct, authorityTypeByte: data[1] },
        });
      } else if (opcode === 4 || opcode === 13) {
        // Approve (4) or ApproveChecked (13)
        const sourceAcct = ix.accountKeyIndexes[0] !== undefined ? allKeys[ix.accountKeyIndexes[0]!] : "unknown";
        const delegateIdx = opcode === 13 ? ix.accountKeyIndexes[2] : ix.accountKeyIndexes[1];
        const delegate = delegateIdx !== undefined ? allKeys[delegateIdx] : "unknown";
        const amount = readU64LE(data, 1);
        if (delegate && delegate !== "unknown") counterpartyAddresses.add(delegate);
        approvals.push({
          standard: "SPL_DELEGATE",
          token: sourceAcct ?? "SPL_ACCOUNT",
          spender: delegate ?? "unknown",
          amountRaw: amount.toString(),
          isUnlimited: amount >= (1n << 60n),
          spenderTrusted: false,
        });
        riskFlags.push({
          code: "SPL_TOKEN_DELEGATE_APPROVAL",
          severity: amount >= (1n << 60n) ? "CRITICAL" : "HIGH",
          message: `Transaction delegates ${std} token spending (${amount.toString()} raw units) on ${sourceAcct} to ${delegate}`,
          evidence: { sourceAcct, delegate, amountRaw: amount.toString() },
        });
      } else if (opcode === 9) {
        // CloseAccount
        const destIdx = ix.accountKeyIndexes[1];
        const dest = destIdx !== undefined ? allKeys[destIdx] : undefined;
        if (dest && dest !== signer) counterpartyAddresses.add(dest);
        riskFlags.push({
          code: "SOLANA_CLOSE_ACCOUNT",
          severity: "LOW",
          message: `Transaction closes ${std} token account and sweeps rent lamports to ${dest ?? "destination"}`,
        });
      } else if (opcode === 3 || opcode === 12) {
        // Transfer (3) / TransferChecked (12)
        const destIdx = opcode === 12 ? ix.accountKeyIndexes[2] : ix.accountKeyIndexes[1];
        const dest = destIdx !== undefined ? allKeys[destIdx] : undefined;
        if (dest && dest !== signer) counterpartyAddresses.add(dest);
      }
    }
  }
  checksExecuted.push("solana_instruction_audit");

  // 3. Fetch pre-tx account states (SOL + ALL SPL token accounts) + run live simulateTransaction + threat intel
  const threatTargets = Array.from(counterpartyAddresses).slice(0, 4);
  const [preAccountsRes, simRes, threatResults] = await Promise.all([
    inspectedAddresses.length > 0
      ? solanaRpcCall<{ value: Array<ParsedAccountEntry | null> }>("getMultipleAccounts", [
          inspectedAddresses,
          { encoding: "jsonParsed", commitment: "confirmed" },
        ]).catch(() => null)
      : Promise.resolve(null),
    solanaRpcCall<SimulateTxRpcResult>("simulateTransaction", [
      params.transactionBase64,
      {
        encoding: "base64",
        sigVerify: false,
        replaceRecentBlockhash: true,
        commitment: "confirmed",
        accounts:
          inspectedAddresses.length > 0
            ? { encoding: "jsonParsed", addresses: inspectedAddresses }
            : undefined,
      },
    ]),
    Promise.all(threatTargets.map((addr) => checkSolanaThreatIntel(addr))),
  ]);

  checksExecuted.push("solana_simulateTransaction");
  for (const tr of threatResults) {
    riskFlags.push(...tr.flags);
  }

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

  // 4. Exact Pre vs Post SOL + SPL / Token-2022 Balance Deltas for signer
  const preAccounts = preAccountsRes?.result.value ?? null;
  const postAccounts = sim.accounts ?? null;
  let balanceDiffRan = false;

  if (signer && preAccounts && postAccounts) {
    balanceDiffRan = true;
    checksExecuted.push("solana_sol_and_spl_balance_diff");

    // 4a. Native SOL delta for signer
    const signerIdx = inspectedAddresses.indexOf(signer);
    if (signerIdx >= 0 && preAccounts[signerIdx] && postAccounts[signerIdx]) {
      const preLamports = BigInt(preAccounts[signerIdx]!.lamports);
      const postLamports = BigInt(postAccounts[signerIdx]!.lamports);
      const solDelta = postLamports - preLamports;
      if (solDelta !== 0n) {
        assetDeltas.push({
          asset: "NATIVE_SOL",
          symbol: "SOL",
          decimals: 9,
          deltaRaw: solDelta.toString(),
          direction: solDelta > 0n ? "IN" : "OUT",
        });
        if (preLamports > 10_000_000n && solDelta < 0n && -solDelta * 100n >= preLamports * 90n) {
          riskFlags.push({
            code: "NEAR_TOTAL_SOL_DRAIN",
            severity: "CRITICAL",
            message: `Transaction drains >=90% of signer's SOL (${(-solDelta).toString()} / ${preLamports.toString()} lamports)`,
            evidence: { preLamports: preLamports.toString(), postLamports: postLamports.toString() },
          });
        }
      }
    }

    // 4b. SPL & Token-2022 balance deltas across ALL token accounts owned by signer
    const splPreByMint = new Map<string, { amount: bigint; decimals: number }>();
    const splPostByMint = new Map<string, { amount: bigint; decimals: number }>();

    for (let i = 0; i < inspectedAddresses.length; i++) {
      const preTok = extractSplTokenBalance(preAccounts[i]);
      const postTok = extractSplTokenBalance(postAccounts[i]);
      if (preTok && preTok.owner === signer) {
        const cur = splPreByMint.get(preTok.mint) ?? { amount: 0n, decimals: preTok.decimals };
        cur.amount += preTok.amount;
        splPreByMint.set(preTok.mint, cur);
      }
      if (postTok && postTok.owner === signer) {
        const cur = splPostByMint.get(postTok.mint) ?? { amount: 0n, decimals: postTok.decimals };
        cur.amount += postTok.amount;
        splPostByMint.set(postTok.mint, cur);
      }
    }

    const allMints = new Set([...splPreByMint.keys(), ...splPostByMint.keys()]);
    for (const mint of allMints) {
      const pre = splPreByMint.get(mint);
      const post = splPostByMint.get(mint);
      const preAmt = pre?.amount ?? 0n;
      const postAmt = post?.amount ?? 0n;
      const delta = postAmt - preAmt;
      if (delta === 0n) continue;

      assetDeltas.push({
        asset: mint,
        decimals: post?.decimals ?? pre?.decimals,
        deltaRaw: delta.toString(),
        direction: delta > 0n ? "IN" : "OUT",
      });

      // Flag draining >=90% of a holder's SPL token balance in a single transaction
      if (preAmt > 0n && delta < 0n && -delta * 100n >= preAmt * 90n) {
        riskFlags.push({
          code: "NEAR_TOTAL_SPL_TOKEN_DRAIN",
          severity: "HIGH",
          message: `Transaction transfers out >=90% of signer's ${mint} SPL token balance (${(-delta).toString()} / ${preAmt.toString()} raw units)`,
          evidence: { mint, preRaw: preAmt.toString(), postRaw: postAmt.toString() },
        });
      }
    }
  } else {
    checksSkipped.push({
      check: "solana_sol_and_spl_balance_diff",
      reason: "Could not fetch pre/post account snapshots from RPC",
    });
  }

  // 4c. Ownership / delegation changes from account state (catches Assign, SetAuthority and Approve done via CPI)
  if (succeeded && signer && preAccounts && postAccounts) {
    riskFlags.push(
      ...detectSolanaStateChanges({
        signer,
        addresses: inspectedAddresses,
        pre: preAccounts,
        post: postAccounts,
        alreadyFlagged: new Set(riskFlags.map((f) => f.code)),
      })
    );
    checksExecuted.push("solana_owner_and_delegate_state_diff");
  }

  // Flag unilateral token/SOL outflow with 0 inflows when tx succeeds
  const outflows = assetDeltas.filter((d) => d.direction === "OUT");
  const inflows = assetDeltas.filter((d) => d.direction === "IN");
  if (succeeded && outflows.length > 0 && inflows.length === 0) {
    riskFlags.push({
      code: "UNILATERAL_ASSET_OUTFLOW",
      severity: "MEDIUM",
      message: `Signer loses ${outflows.length} asset(s) with 0 assets received in return`,
      evidence: { outflows },
    });
  }

  // Also check CPI logs as defense-in-depth (e.g., if a wrapper program invokes SetAuthority via CPI)
  for (const line of logs) {
    if (/Instruction:\s*SetAuthority\b/i.test(line) && !riskFlags.some((f) => f.code === "SOLANA_SET_AUTHORITY_DETECTED")) {
      riskFlags.push({
        code: "SOLANA_CPI_SET_AUTHORITY_DETECTED",
        severity: "CRITICAL",
        message: "CPI execution log invoked SetAuthority — potential wallet/token-account hijack",
        evidence: { log: line },
      });
    }
  }

  const coverage: CoverageReport = {
    complete: balanceDiffRan && !altUnresolved,
    checksExecuted,
    checksSkipped,
  };

  const { verdict, riskScore } = computeVerdict(riskFlags, coverage);

  return {
    verdict,
    riskScore,
    vm: "SVM",
    chain: "solana",
    coverage,
    simulation: {
      succeeded,
      method: "solana:simulateTransaction+binaryIxDecode",
      blockNumber: slot,
      gasUsed: String(unitsConsumed),
      totalFeeNative: String(5000 * Math.max(1, tx.signatures.length)),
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
