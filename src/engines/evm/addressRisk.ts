import { decodeFunctionResult, encodeFunctionData, parseAbi } from "viem";
import { APP_CONFIG, CANONICAL_ASSETS, EVM_CHAINS, type EvmChain } from "../../config.ts";
import { checkEvmThreatIntel } from "../../services/threatIntel.ts";
import {
  computeVerdict,
  type AddressRiskResponse,
  type CoverageReport,
  type RiskFlag,
} from "../../types.ts";
import { analyzeEvmBytecode, ethCallRaw, ethGetCode, parseEip7702Delegate, resolveEvmProxy } from "./rpc.ts";

const OWNER_ABI = parseAbi(["function owner() view returns (address)"]);

export async function runEvmAddressRisk(params: {
  chain: EvmChain;
  address: string;
}): Promise<AddressRiskResponse> {
  const startedAt = performance.now();
  const cfg = EVM_CHAINS[params.chain];
  const addrLower = params.address.toLowerCase();
  const riskFlags: RiskFlag[] = [];
  const checksExecuted: string[] = ["evm_bytecode", "ofac_local_threat_registry"];
  const checksSkipped: CoverageReport["checksSkipped"] = [];

  const [code, threat] = await Promise.all([
    ethGetCode(params.chain, params.address),
    checkEvmThreatIntel(params.chain, params.address),
  ]);

  if (threat.liveChecked) {
    checksExecuted.push("goplus_address_security");
  } else {
    checksSkipped.push({
      check: "goplus_address_security",
      reason: threat.liveError ?? "GoPlus address security feed unavailable",
    });
  }
  riskFlags.push(...threat.flags);

  const isContract = code !== "0x" && code.length > 2;
  const isKnownRouter = cfg.trustedSpenders.has(addrLower);
  const isCanonicalAsset = CANONICAL_ASSETS[params.chain].has(addrLower);

  if (!isContract) {
    riskFlags.push({
      code: "ADDRESS_IS_EOA",
      severity: "INFO",
      message: "Address is an Externally Owned Account (no smart contract code)",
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
      vm: "EVM",
      chain: params.chain,
      address: params.address,
      coverage,
      classification: "EOA",
      details: { isContract: false, codeSizeBytes: 0, liveThreatIntelChecked: threat.liveChecked },
      riskFlags,
      checkedAt: new Date().toISOString(),
      latencyMs: Math.round(performance.now() - startedAt),
    };
  }

  // EIP-7702: an EOA whose code is a delegation designator. It is still a key-controlled account, but every call to
  // it runs the delegate's code in the EOA's context — a malicious delegate (e.g. a "sweeper") can move anything
  // that arrives. Classify it as what it is and judge the DELEGATE, not the 23-byte designator.
  const delegate = parseEip7702Delegate(code);
  if (delegate) {
    const [delegateCode, delegateThreat] = await Promise.all([
      ethGetCode(params.chain, delegate).catch(() => null),
      checkEvmThreatIntel(params.chain, delegate),
    ]);
    checksExecuted.push("eip7702_delegate_inspection");
    const isKnownDelegate = APP_CONFIG.known7702Delegates.has(delegate.toLowerCase());
    const delegateAnalysis = delegateCode ? analyzeEvmBytecode(delegateCode) : null;

    for (const f of delegateThreat.flags) {
      riskFlags.push({ ...f, message: `EIP-7702 delegate ${delegate}: ${f.message}` });
    }
    if (delegateCode === null) {
      checksSkipped.push({ check: "eip7702_delegate_bytecode", reason: "Failed to fetch delegate bytecode" });
    } else if (delegateCode === "0x") {
      riskFlags.push({
        code: "EIP7702_DELEGATE_HAS_NO_CODE",
        severity: "LOW",
        message: `Account is EIP-7702 delegated to ${delegate}, which has no code (calls to the account do nothing)`,
      });
    } else if (delegateAnalysis?.hasSelfdestructOpcode) {
      riskFlags.push({
        code: "CONTRACT_HAS_SELFDESTRUCT",
        severity: "HIGH",
        message: `EIP-7702 delegate ${delegate} bytecode contains SELFDESTRUCT opcode`,
      });
    }
    riskFlags.push(
      isKnownDelegate
        ? {
            code: "EIP7702_DELEGATED_EOA",
            severity: "INFO",
            message: `Account is an EOA delegated (EIP-7702) to configured well-known implementation ${delegate}`,
          }
        : {
            code: "EIP7702_DELEGATED_TO_UNVERIFIED_CODE",
            severity: "LOW",
            message: `Account is an EOA delegated (EIP-7702) to ${delegate}. Funds sent to it are handled by that code; a malicious delegate can sweep them. Verify the delegate before sending value.`,
            evidence: { delegate },
          }
    );

    const coverage: CoverageReport = {
      complete:
        (threat.liveChecked || threat.flags.length > 0) &&
        delegateCode !== null &&
        (delegateThreat.liveChecked || delegateThreat.flags.length > 0),
      checksExecuted,
      checksSkipped,
    };
    if (!delegateThreat.liveChecked) {
      checksSkipped.push({
        check: "goplus_address_security_delegate",
        reason: delegateThreat.liveError ?? "GoPlus address security feed unavailable",
      });
    }
    const { verdict, riskScore } = computeVerdict(riskFlags, coverage);
    return {
      verdict,
      riskScore,
      vm: "EVM",
      chain: params.chain,
      address: params.address,
      coverage,
      classification: "EIP7702_DELEGATED_EOA",
      details: {
        isContract: false,
        isEip7702Delegated: true,
        delegate,
        isKnownDelegate,
        delegateCodeSizeBytes: delegateAnalysis?.codeSizeBytes ?? 0,
        delegateDangerousSelectors: delegateAnalysis?.dangerousSelectors ?? [],
        liveThreatIntelChecked: threat.liveChecked,
      },
      riskFlags,
      checkedAt: new Date().toISOString(),
      latencyMs: Math.round(performance.now() - startedAt),
    };
  }

  const proxyInfo = await resolveEvmProxy(params.chain, params.address, code);
  const inspectedCode =
    proxyInfo.isProxy && proxyInfo.implementation
      ? await ethGetCode(params.chain, proxyInfo.implementation).catch(() => code)
      : code;
  const codeAnalysis = analyzeEvmBytecode(inspectedCode);
  checksExecuted.push("evm_proxy_and_selector_scan");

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
  if (proxyInfo.isProxy && !isKnownRouter && !isCanonicalAsset) {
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

  const coverage: CoverageReport = {
    complete: threat.liveChecked || threat.flags.length > 0 || isKnownRouter || isCanonicalAsset,
    checksExecuted,
    checksSkipped,
  };
  const { verdict, riskScore } = computeVerdict(riskFlags, coverage);

  return {
    verdict,
    riskScore,
    vm: "EVM",
    chain: params.chain,
    address: params.address,
    coverage,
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
      liveThreatIntelChecked: threat.liveChecked,
    },
    riskFlags,
    checkedAt: new Date().toISOString(),
    latencyMs: Math.round(performance.now() - startedAt),
  };
}
