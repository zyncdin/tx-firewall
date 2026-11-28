import { computeVerdict, type AddressRiskResponse, type RiskFlag } from "../../types.ts";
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

  const { result } = await solanaRpcCall<ParsedAcctInfo>("getAccountInfo", [
    params.address,
    { encoding: "jsonParsed", commitment: "confirmed" },
  ]);

  const acct = result.value;
  if (!acct) {
    return {
      verdict: "WARN",
      riskScore: 25,
      vm: "SVM",
      chain: "solana",
      address: params.address,
      classification: "UNINITIALIZED",
      details: { exists: false },
      riskFlags: [
        {
          code: "ACCOUNT_UNINITIALIZED",
          severity: "MEDIUM",
          message: "Solana account does not exist or has 0 lamports on-chain",
        },
      ],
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

  const { verdict, riskScore } = computeVerdict(riskFlags);

  return {
    verdict,
    riskScore,
    vm: "SVM",
    chain: "solana",
    address: params.address,
    classification,
    details: {
      lamports: acct.lamports,
      ownerProgram: acct.owner,
      executable: acct.executable,
      parsedType: !Array.isArray(acct.data) ? acct.data.parsed?.type : undefined,
    },
    riskFlags,
    checkedAt: new Date().toISOString(),
    latencyMs: Math.round(performance.now() - startedAt),
  };
}
