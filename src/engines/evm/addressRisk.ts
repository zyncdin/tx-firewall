import { encodeFunctionData, decodeFunctionResult, parseAbi } from "viem";
import { EVM_CHAINS, type EvmChain } from "../../config.ts";
import { computeVerdict, type AddressRiskResponse, type RiskFlag } from "../../types.ts";
import { analyzeEvmBytecode, ethCallRaw, ethGetCode, resolveEvmProxy } from "./rpc.ts";

const OWNER_ABI = parseAbi(["function owner() view returns (address)"]);

export async function runEvmAddressRisk(params: {
  chain: EvmChain;
  address: string;
}): Promise<AddressRiskResponse> {
  const startedAt = performance.now();
  const cfg = EVM_CHAINS[params.chain];
  const addrLower = params.address.toLowerCase();
  const riskFlags: RiskFlag[] = [];

  const code = await ethGetCode(params.chain, params.address);
  const isContract = code !== "0x" && code.length > 2;

  if (!isContract) {
    return {
      verdict: "SAFE",
      riskScore: 0,
      vm: "EVM",
      chain: params.chain,
      address: params.address,
      classification: "EOA",
      details: { isContract: false, codeSizeBytes: 0 },
      riskFlags: [
        {
          code: "ADDRESS_IS_EOA",
          severity: "INFO",
          message: "Address is an Externally Owned Account (no smart contract code)",
        },
      ],
      checkedAt: new Date().toISOString(),
      latencyMs: Math.round(performance.now() - startedAt),
    };
  }

  const isKnownRouter = cfg.trustedSpenders.has(addrLower);
  const proxyInfo = await resolveEvmProxy(params.chain, params.address, code);
  const inspectedCode =
    proxyInfo.isProxy && proxyInfo.implementation
      ? await ethGetCode(params.chain, proxyInfo.implementation).catch(() => code)
      : code;
  const codeAnalysis = analyzeEvmBytecode(inspectedCode);

  let owner: string | null = null;
  const ownerRaw = await ethCallRaw(
    params.chain,
    params.address,
    encodeFunctionData({ abi: OWNER_ABI, functionName: "owner" })
  );
  if (ownerRaw && ownerRaw.length >= 66) {
    try {
      owner = decodeFunctionResult({ abi: OWNER_ABI, functionName: "owner", data: ownerRaw }) as string;
    } catch {
      owner = null;
    }
  }

  if (codeAnalysis.hasSelfdestructOpcode && !isKnownRouter) {
    riskFlags.push({
      code: "CONTRACT_HAS_SELFDESTRUCT",
      severity: "HIGH",
      message: "Contract bytecode contains SELFDESTRUCT opcode",
    });
  }
  if (proxyInfo.isProxy && !isKnownRouter) {
    riskFlags.push({
      code: "UPGRADEABLE_PROXY",
      severity: "LOW",
      message: `Contract is an upgradeable ${proxyInfo.proxyType} proxy (${proxyInfo.implementation})`,
    });
  }
  if (codeAnalysis.codeSizeBytes < 100 && !proxyInfo.isProxy) {
    riskFlags.push({
      code: "TINY_CUSTOM_BYTECODE",
      severity: "LOW",
      message: `Minimal unverified contract bytecode (${codeAnalysis.codeSizeBytes} bytes)`,
    });
  }
  if (isKnownRouter) {
    riskFlags.push({
      code: "KNOWN_PROTOCOL_ROUTER",
      severity: "INFO",
      message: "Address matches canonical allowlisted DEX router",
    });
  }

  const { verdict, riskScore } = computeVerdict(riskFlags);

  return {
    verdict,
    riskScore,
    vm: "EVM",
    chain: params.chain,
    address: params.address,
    classification: isKnownRouter
      ? "KNOWN_ROUTER"
      : proxyInfo.isProxy
        ? "PROXY_CONTRACT"
        : "CONTRACT",
    details: {
      isContract: true,
      isKnownRouter,
      codeSizeBytes: codeAnalysis.codeSizeBytes,
      proxy: proxyInfo,
      owner,
      dangerousSelectors: codeAnalysis.dangerousSelectors,
      hasDelegatecallOpcode: codeAnalysis.hasDelegatecallOpcode,
      hasSelfdestructOpcode: codeAnalysis.hasSelfdestructOpcode,
    },
    riskFlags,
    checkedAt: new Date().toISOString(),
    latencyMs: Math.round(performance.now() - startedAt),
  };
}
