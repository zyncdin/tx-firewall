import { CANONICAL_ASSETS } from "../../config.ts";
import { checkSolanaThreatIntel } from "../../services/threatIntel.ts";
import {
  computeVerdict,
  type AddressRiskResponse,
  type CoverageReport,
  type RiskFlag,
} from "../../types.ts";
import { solanaRpcCall } from "./preflight.ts";

const SYSTEM_PROGRAM = "11111111111111111111111111111111";
const BPF_UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

interface ParsedAcctInfo {
  value: {
    lamports: number;
    owner: string;
    executable: boolean;
    data: { program?: string; parsed?: { type?: string; info?: Record<string, unknown> } } | [string, string];
  } | null;
}

export async function runSolanaAddressRisk(params: {
  address: string;
}): Promise<AddressRiskResponse> {
  const startedAt = performance.now();
  const riskFlags: RiskFlag[] = [];
  const checksExecuted: string[] = ["solana_account_info"];
  const checksSkipped: CoverageReport["checksSkipped"] = [];

  const [acctRes, threat] = await Promise.all([
    solanaRpcCall<ParsedAcctInfo>("getAccountInfo", [
      params.address,
      { encoding: "jsonParsed", commitment: "confirmed" },
    ]),
    checkSolanaThreatIntel(params.address),
  ]);

  if (!threat.liveChecked) {
    checksSkipped.push({
      check: "live_solana_address_reputation_feed",
      reason: threat.liveError ?? "No live Solana non-mint address reputation feed configured",
      // No reputation feed exists for arbitrary Solana addresses, so this gap cannot be closed by retrying.
      // An UNKNOWN verdict caused by it is returned as HTTP 501 and is not charged (see services/billing.ts).
      structural: true,
    });
  }
  riskFlags.push(...threat.flags);

  const acct = acctRes.result.value;
  if (!acct) {
    riskFlags.push({
      code: "ACCOUNT_UNINITIALIZED",
      severity: "MEDIUM",
      message: "Solana account does not exist or has 0 lamports on-chain",
    });
    const coverage: CoverageReport = {
      complete: threat.liveChecked || threat.flags.length > 0,
      checksExecuted,
      checksSkipped,
    };
    const { verdict, riskScore } = computeVerdict(riskFlags, coverage);
    return {
      verdict,
      riskScore,
      vm: "SVM",
      chain: "solana",
      address: params.address,
      coverage,
      classification: "UNINITIALIZED",
      details: { exists: false, liveThreatIntelChecked: threat.liveChecked },
      riskFlags,
      checkedAt: new Date().toISOString(),
      latencyMs: Math.round(performance.now() - startedAt),
    };
  }

  let classification = "PROGRAM_ACCOUNT";
  if (acct.executable) {
    classification = acct.owner === BPF_UPGRADEABLE_LOADER ? "UPGRADEABLE_PROGRAM" : "IMMUTABLE_PROGRAM";
    if (acct.owner === BPF_UPGRADEABLE_LOADER) {
      riskFlags.push({
        code: "UPGRADEABLE_BPF_PROGRAM",
        severity: "LOW",
        message: "Executable program uses BPFLoaderUpgradeable; verify upgrade authority before granting high trust",
      });
    }
  } else if (acct.owner === SYSTEM_PROGRAM) {
    classification = "WALLET";
  } else if (acct.owner === TOKEN_PROGRAM || acct.owner === TOKEN_2022_PROGRAM) {
    const parsedType = !Array.isArray(acct.data) ? acct.data.parsed?.type : undefined;
    classification =
      acct.owner === TOKEN_2022_PROGRAM
        ? `TOKEN_2022_${(parsedType ?? "ACCOUNT").toUpperCase()}`
        : `SPL_${(parsedType ?? "ACCOUNT").toUpperCase()}`;
  }

  const isCanonical = CANONICAL_ASSETS.solana.has(params.address);
  const coverage: CoverageReport = {
    complete: threat.liveChecked || threat.flags.length > 0 || isCanonical,
    checksExecuted,
    checksSkipped,
  };
  const { verdict, riskScore } = computeVerdict(riskFlags, coverage);

  return {
    verdict,
    riskScore,
    vm: "SVM",
    chain: "solana",
    address: params.address,
    coverage,
    classification,
    details: {
      lamports: acct.lamports,
      ownerProgram: acct.owner,
      executable: acct.executable,
      parsedType: !Array.isArray(acct.data) ? acct.data.parsed?.type : undefined,
      liveThreatIntelChecked: threat.liveChecked,
    },
    riskFlags,
    checkedAt: new Date().toISOString(),
    latencyMs: Math.round(performance.now() - startedAt),
  };
}
