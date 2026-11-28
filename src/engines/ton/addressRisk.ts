import { computeVerdict, type AddressRiskResponse, type RiskFlag } from "../../types.ts";
import { tonApiFetch } from "./preflight.ts";

interface TonAccountInfo {
  address: string;
  balance: number;
  status: string; // active | uninit | frozen | nonexist
  name?: string;
  is_scam?: boolean;
  is_wallet?: boolean;
  interfaces?: string[];
  code_hash?: string;
}

export async function runTonAddressRisk(params: {
  address: string;
}): Promise<AddressRiskResponse> {
  const startedAt = performance.now();
  const riskFlags: RiskFlag[] = [];

  const acct = await tonApiFetch<TonAccountInfo>(`/v2/accounts/${encodeURIComponent(params.address)}`);

  if (acct.is_scam) {
    riskFlags.push({
      code: "TON_FLAGGED_SCAM",
      severity: "CRITICAL",
      message: "Address is explicitly flagged as SCAM on TON (TonAPI reputation index)",
    });
  }

  if (acct.status === "frozen") {
    riskFlags.push({
      code: "TON_ACCOUNT_FROZEN",
      severity: "HIGH",
      message: "TON smart contract account is frozen due to unpaid storage fees",
    });
  } else if (acct.status === "uninit" || acct.status === "nonexist") {
    riskFlags.push({
      code: "TON_ACCOUNT_UNINIT",
      severity: "LOW",
      message: `TON account status is '${acct.status}' (no active deployed contract state)`,
    });
  }

  const ifaces = acct.interfaces ?? [];
  const classification = acct.is_wallet
    ? ifaces[0]?.toUpperCase() ?? "TON_WALLET"
    : ifaces.length > 0
      ? ifaces[0]!.toUpperCase()
      : acct.status === "active"
        ? "TVM_CONTRACT"
        : acct.status.toUpperCase();

  const { verdict, riskScore } = computeVerdict(riskFlags);

  return {
    verdict,
    riskScore,
    vm: "TVM",
    chain: "ton",
    address: params.address,
    classification,
    details: {
      rawAddress: acct.address,
      balanceNanoTon: acct.balance,
      status: acct.status,
      name: acct.name,
      isWallet: acct.is_wallet,
      isScam: acct.is_scam ?? false,
      interfaces: ifaces,
      codeHash: acct.code_hash,
    },
    riskFlags,
    checkedAt: new Date().toISOString(),
    latencyMs: Math.round(performance.now() - startedAt),
  };
}
