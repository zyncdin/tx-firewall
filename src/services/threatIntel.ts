import { APP_CONFIG, CANONICAL_ASSETS, EVM_CHAINS, type EvmChain } from "../config.ts";
import type { RiskFlag } from "../types.ts";

export interface ThreatRecord {
  label: string;
  category: "OFAC_SANCTIONED" | "EXPLOITER" | "MIXER" | "DRAINER";
  source: string;
}

/**
 * Bundled high-confidence OFAC SDN, exploiter, mixer, and drainer registry (lowercase for EVM).
 * Provides deterministic 0ms detection even if third-party threat feeds are offline.
 */
const EVM_THREAT_REGISTRY: ReadonlyMap<string, ThreatRecord> = new Map([
  // OFAC SDN / Lazarus Group
  ["0x098b716b8aaf21512996dc57eb0615e2383e2f96", { label: "Ronin Bridge Exploiter (OFAC SDN / Lazarus)", category: "OFAC_SANCTIONED", source: "OFAC_SDN" }],
  ["0xa0e1c89ef1a489c9c7de96311ed5ce5d32c20e4b", { label: "Harmony Horizon Bridge Exploiter (OFAC SDN / Lazarus)", category: "OFAC_SANCTIONED", source: "OFAC_SDN" }],
  ["0x3cffd56b47b7b41c56258d9c7731abadc360e073", { label: "Lazarus Group OFAC SDN Wallet", category: "OFAC_SANCTIONED", source: "OFAC_SDN" }],
  ["0x53b6936513e738f44fb50d2b9476730c0ab3bfc1", { label: "Lazarus Group OFAC SDN Wallet", category: "OFAC_SANCTIONED", source: "OFAC_SDN" }],
  ["0x6f1ca141a28907f78ebaa64fb83a9088b02a8352", { label: "Garantex Sanctioned Exchange (OFAC SDN)", category: "OFAC_SANCTIONED", source: "OFAC_SDN" }],

  // Tornado Cash (OFAC-listed routers & pools)
  ["0xd90e2f925da726b50c4ed8d0fb90ad053324f31b", { label: "Tornado Cash Router", category: "MIXER", source: "OFAC_SDN" }],
  ["0x722122df12d4e14e13ac3b6895a86e84145b6967", { label: "Tornado Cash Proxy", category: "MIXER", source: "OFAC_SDN" }],
  ["0x8589427373d6d84e98730d7795d8f6f8731fda16", { label: "Tornado Cash Governance / Router", category: "MIXER", source: "OFAC_SDN" }],
  ["0x12d66f87a04a9e220743712ce6d9bb1b5616b8fc", { label: "Tornado Cash 0.1 ETH Pool", category: "MIXER", source: "OFAC_SDN" }],
  ["0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936", { label: "Tornado Cash 1 ETH Pool", category: "MIXER", source: "OFAC_SDN" }],
  ["0x910cbd523d972eb0a6f4cae4618ad62622b39dbf", { label: "Tornado Cash 10 ETH Pool", category: "MIXER", source: "OFAC_SDN" }],
  ["0xa160cdab225685da1d56aa342ad8841c3b53f291", { label: "Tornado Cash 100 ETH Pool", category: "MIXER", source: "OFAC_SDN" }],

  // Major Wallet Drainers (Inferno / Pink / Angel / Monkey)
  ["0x0000db5c8b030ae20308ac975898e09741e70000", { label: "Inferno Drainer Contract", category: "DRAINER", source: "PUBLIC_THREAT_FEED" }],
  ["0x000087a4d5c627b665d1c0c5a5c7e7c8a56d0000", { label: "Inferno Drainer Variant", category: "DRAINER", source: "PUBLIC_THREAT_FEED" }],
  ["0x63605e53d422c4f1ac0e01390ac5afaf84c4556b", { label: "Pink Drainer Fee Wallet", category: "DRAINER", source: "PUBLIC_THREAT_FEED" }],
  ["0x412f10aad97fd78da6736387fe2c84931ac20313", { label: "Angel Drainer Infrastructure", category: "DRAINER", source: "PUBLIC_THREAT_FEED" }],
  ["0x00000000ae347930bd1e7b0f35588b92280f9e75", { label: "Monkey Drainer", category: "DRAINER", source: "PUBLIC_THREAT_FEED" }],

  // Notable Protocol Exploiters
  ["0x59abf3837fa962d6853b4cc0a19513aa031fd32b", { label: "FTX Accounts Drainer", category: "EXPLOITER", source: "PUBLIC_THREAT_FEED" }],
  ["0xb66cd966670d962c227b3eaba30a872dbfb995db", { label: "Euler Finance Exploiter", category: "EXPLOITER", source: "PUBLIC_THREAT_FEED" }],
  ["0x47666fab8bd0ac7003bce3f5c3585383f09486e2", { label: "Bybit Cold-Wallet Exploiter (Lazarus)", category: "EXPLOITER", source: "PUBLIC_THREAT_FEED" }],
  ["0x04b21735e93fa3f8df70e2da89e6922616891a88", { label: "WazirX Exploiter (Lazarus)", category: "EXPLOITER", source: "PUBLIC_THREAT_FEED" }],
]);

// Solana local threat registry (add only verified, documented exploiter/drainer addresses — never placeholders)
const SOLANA_THREAT_REGISTRY: ReadonlyMap<string, ThreatRecord> = new Map();

export function lookupLocalThreat(chain: string, address: string): ThreatRecord | null {
  if (chain === "solana") return SOLANA_THREAT_REGISTRY.get(address) ?? null;
  if (chain === "ton") return null;
  return EVM_THREAT_REGISTRY.get(address.toLowerCase()) ?? null;
}

interface GoPlusAddressResult {
  code: number;
  result?: Record<string, string | undefined>;
}

const GOPLUS_CACHE = new Map<string, { expiresAt: number; flags: RiskFlag[]; ok: boolean }>();
const GOPLUS_TTL_MS = 15 * 60_000;
const GOPLUS_INFLIGHT = new Map<string, Promise<{ flags: RiskFlag[]; liveChecked: boolean; liveError?: string }>>();

// Lightweight pacing queue prevents a single burst of requests from tripping GoPlus free-tier 4029 limits
let goplusQueueTail: Promise<void> = Promise.resolve();
let lastGoplusCallMs = 0;
const GOPLUS_MIN_SPACING_MS = 300;

async function pacedGoplusFetch(url: string): Promise<Response> {
  const prev = goplusQueueTail;
  let release!: () => void;
  goplusQueueTail = new Promise<void>((res) => {
    release = res;
  });
  await prev;
  try {
    const wait = Math.max(0, GOPLUS_MIN_SPACING_MS - (Date.now() - lastGoplusCallMs));
    if (wait > 0) await Bun.sleep(wait);
    lastGoplusCallMs = Date.now();
    const headers: Record<string, string> = {
      Accept: "application/json",
      "User-Agent": "tx-firewall/2.0",
    };
    if (process.env.GOPLUS_API_KEY) {
      headers["Authorization"] = process.env.GOPLUS_API_KEY;
    }
    return await fetch(url, {
      headers,
      signal: AbortSignal.timeout(Math.min(APP_CONFIG.simTimeoutMs, 3500)),
    });
  } finally {
    release();
  }
}

const GOPLUS_MALICIOUS_FIELDS: Array<{ field: string; code: string; label: string; severity: "CRITICAL" | "HIGH" }> = [
  { field: "sanctioned", code: "GOPLUS_SANCTIONED_ADDRESS", label: "Address is flagged as sanctioned", severity: "CRITICAL" },
  { field: "blacklist_doubt", code: "GOPLUS_BLACKLISTED_ADDRESS", label: "Address flagged on security blacklists (SlowMist/BlockSec/OFAC)", severity: "CRITICAL" },
  { field: "phishing_activities", code: "GOPLUS_PHISHING_ACTIVITY", label: "Address linked to phishing / drainer activity", severity: "CRITICAL" },
  { field: "stealing_attack", code: "GOPLUS_STEALING_ATTACK", label: "Address linked to fund-stealing attack", severity: "CRITICAL" },
  { field: "financial_crime", code: "GOPLUS_FINANCIAL_CRIME", label: "Address linked to financial crime", severity: "CRITICAL" },
  { field: "cybercrime", code: "GOPLUS_CYBERCRIME", label: "Address linked to cybercrime", severity: "CRITICAL" },
  { field: "money_laundering", code: "GOPLUS_MONEY_LAUNDERING", label: "Address linked to money laundering / mixer", severity: "CRITICAL" },
  { field: "darkweb_transactions", code: "GOPLUS_DARKWEB", label: "Address linked to darkweb transactions", severity: "HIGH" },
  { field: "malicious_mining_activities", code: "GOPLUS_MALICIOUS_MINING", label: "Address linked to malicious mining / malware", severity: "HIGH" },
  { field: "blackmail_activities", code: "GOPLUS_BLACKMAIL", label: "Address linked to extortion/blackmail", severity: "CRITICAL" },
  { field: "honeypot_related_address", code: "GOPLUS_HONEYPOT_RELATED", label: "Address linked to honeypot contract or scam token interaction", severity: "HIGH" },
  { field: "fake_token", code: "GOPLUS_FAKE_TOKEN", label: "Address linked to counterfeit/fake token", severity: "HIGH" },
  { field: "mixer", code: "GOPLUS_MIXER", label: "Address linked to coin mixer", severity: "HIGH" },
];

export async function checkEvmThreatIntel(
  chain: EvmChain,
  address: string
): Promise<{ flags: RiskFlag[]; liveChecked: boolean; liveError?: string }> {
  const flags: RiskFlag[] = [];
  const addrLower = address.toLowerCase();
  const local = lookupLocalThreat(chain, addrLower);
  if (local) {
    flags.push({
      code: `THREAT_${local.category}`,
      severity: "CRITICAL",
      message: `${local.label} (matched local ${local.source} registry)`,
      evidence: { address, ...local },
    });
  }

  // Canonical system contracts (WETH, USDC, canonical routers) frequently trigger false-positive
  // GoPlus `honeypot_related_address` flags because scam tokens pair against WETH/routers.
  if (CANONICAL_ASSETS[chain].has(addrLower) || EVM_CHAINS[chain].trustedSpenders.has(addrLower)) {
    return { flags, liveChecked: true };
  }

  const chainId = EVM_CHAINS[chain].chainId;
  const cacheKey = `${chainId}:${addrLower}`;
  const cached = GOPLUS_CACHE.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    return { flags: [...flags, ...cached.flags], liveChecked: cached.ok };
  }

  let inflight = GOPLUS_INFLIGHT.get(cacheKey);
  if (!inflight) {
    inflight = (async () => {
      try {
        for (let attempt = 0; attempt < 2; attempt++) {
          const res = await pacedGoplusFetch(
            `https://api.gopluslabs.io/api/v1/address_security/${addrLower}?chain_id=${chainId}`
          );
          if (res.status === 429 && attempt === 0) {
            await Bun.sleep(600);
            continue;
          }
          if (!res.ok) {
            return { flags: [], liveChecked: false, liveError: `GoPlus HTTP ${res.status}` };
          }
          const json = (await res.json()) as GoPlusAddressResult;
          if (json.code === 4029 && attempt === 0) {
            await Bun.sleep(600);
            continue;
          }
          if (json.code !== 1 || !json.result) {
            return { flags: [], liveChecked: false, liveError: `GoPlus code=${json.code}` };
          }

          const gpFlags: RiskFlag[] = [];
          for (const check of GOPLUS_MALICIOUS_FIELDS) {
            if (json.result[check.field] === "1") {
              gpFlags.push({
                code: check.code,
                severity: check.severity,
                message: `${check.label} (GoPlus address security)`,
                evidence: { address, dataSource: json.result.data_source },
              });
            }
          }
          GOPLUS_CACHE.set(cacheKey, { expiresAt: Date.now() + GOPLUS_TTL_MS, flags: gpFlags, ok: true });
          return { flags: gpFlags, liveChecked: true };
        }
        return { flags: [], liveChecked: false, liveError: "GoPlus rate limited (4029)" };
      } catch (err) {
        return {
          flags: [],
          liveChecked: false,
          liveError: err instanceof Error ? err.message : String(err),
        };
      } finally {
        GOPLUS_INFLIGHT.delete(cacheKey);
      }
    })();
    GOPLUS_INFLIGHT.set(cacheKey, inflight);
  }

  const res = await inflight;
  return { flags: [...flags, ...res.flags], liveChecked: res.liveChecked, liveError: res.liveError };
}

export async function checkSolanaThreatIntel(
  address: string
): Promise<{ flags: RiskFlag[]; liveChecked: boolean; liveError?: string }> {
  const flags: RiskFlag[] = [];
  const local = lookupLocalThreat("solana", address);
  if (local) {
    flags.push({
      code: `THREAT_${local.category}`,
      severity: "CRITICAL",
      message: `${local.label} (matched local ${local.source} registry)`,
      evidence: { address, ...local },
    });
  }
  // Honest fail-closed reporting: no live Solana non-mint address reputation feed is queried yet
  // (GoPlus address_security?chain_id=solana returns code=5000).
  return {
    flags,
    liveChecked: false,
    liveError: "No live Solana non-mint address reputation feed configured",
  };
}

const TOKEN_INTEL_CACHE = new Map<string, { expiresAt: number; flags: RiskFlag[]; ok: boolean }>();

export async function checkEvmTokenIntel(
  chain: EvmChain,
  tokenAddress: string
): Promise<{ flags: RiskFlag[]; liveChecked: boolean; liveError?: string }> {
  const flags: RiskFlag[] = [];
  const addrLower = tokenAddress.toLowerCase();
  const local = lookupLocalThreat(chain, addrLower);
  if (local) {
    flags.push({
      code: `THREAT_${local.category}`,
      severity: "CRITICAL",
      message: `${local.label} (matched local ${local.source} registry)`,
      evidence: { address: tokenAddress, ...local },
    });
  }

  if (CANONICAL_ASSETS[chain].has(addrLower)) {
    return { flags, liveChecked: true };
  }

  const chainId = EVM_CHAINS[chain].chainId;
  const cacheKey = `evm_tok:${chainId}:${addrLower}`;
  const cached = TOKEN_INTEL_CACHE.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    return { flags: [...flags, ...cached.flags], liveChecked: cached.ok };
  }

  try {
    for (let attempt = 0; attempt < 2; attempt++) {
      const res = await pacedGoplusFetch(
        `https://api.gopluslabs.io/api/v1/token_security/${chainId}?contract_addresses=${addrLower}`
      );
      if (res.status === 429 && attempt === 0) {
        await Bun.sleep(600);
        continue;
      }
      if (!res.ok) return { flags, liveChecked: false, liveError: `GoPlus token_security HTTP ${res.status}` };
      const json = (await res.json()) as { code: number; result?: Record<string, Record<string, unknown>> };
      if (json.code === 4029 && attempt === 0) {
        await Bun.sleep(600);
        continue;
      }
      const info = json.code === 1 ? json.result?.[addrLower] : undefined;
      if (!info) return { flags, liveChecked: false, liveError: `GoPlus token_security empty (code=${json.code})` };

      const gpFlags: RiskFlag[] = [];
      if (info.is_honeypot === "1") {
        gpFlags.push({
          code: "GOPLUS_CONFIRMED_HONEYPOT",
          severity: "CRITICAL",
          message: "GoPlus token security flags this token as a honeypot",
        });
      }
      if (info.cannot_sell_all === "1") {
        gpFlags.push({
          code: "GOPLUS_CANNOT_SELL_ALL",
          severity: "HIGH",
          message: "GoPlus token security flags that holders cannot sell 100% of balance",
        });
      }
      if (info.cannot_buy === "1") {
        gpFlags.push({
          code: "GOPLUS_CANNOT_BUY",
          severity: "HIGH",
          message: "GoPlus token security flags that token cannot be bought",
        });
      }
      if (info.can_take_back_ownership === "1") {
        gpFlags.push({
          code: "GOPLUS_OWNERSHIP_TAKEBACK",
          severity: "HIGH",
          message: "Token contract allows previous owner to reclaim ownership after renouncing",
        });
      }
      if (info.hidden_owner === "1") {
        gpFlags.push({
          code: "GOPLUS_HIDDEN_OWNER",
          severity: "MEDIUM",
          message: "Token contract has a hidden owner",
        });
      }
      if (info.selfdestruct === "1") {
        gpFlags.push({
          code: "GOPLUS_SELFDESTRUCT",
          severity: "HIGH",
          message: "GoPlus token security flags selfdestruct capability",
        });
      }

      TOKEN_INTEL_CACHE.set(cacheKey, { expiresAt: Date.now() + GOPLUS_TTL_MS, flags: gpFlags, ok: true });
      return { flags: [...flags, ...gpFlags], liveChecked: true };
    }
    return { flags, liveChecked: false, liveError: "GoPlus token_security rate limited (4029)" };
  } catch (err) {
    return { flags, liveChecked: false, liveError: err instanceof Error ? err.message : String(err) };
  }
}

export async function checkSolanaTokenIntel(
  mint: string
): Promise<{ flags: RiskFlag[]; liveChecked: boolean; liveError?: string }> {
  const flags: RiskFlag[] = [];
  const local = lookupLocalThreat("solana", mint);
  if (local) {
    flags.push({
      code: `THREAT_${local.category}`,
      severity: "CRITICAL",
      message: `${local.label} (matched local ${local.source} registry)`,
      evidence: { address: mint, ...local },
    });
  }

  if (CANONICAL_ASSETS.solana.has(mint)) {
    return { flags, liveChecked: true };
  }

  const cacheKey = `sol_tok:${mint}`;
  const cached = TOKEN_INTEL_CACHE.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    return { flags: [...flags, ...cached.flags], liveChecked: cached.ok };
  }

  try {
    for (let attempt = 0; attempt < 2; attempt++) {
      const res = await pacedGoplusFetch(
        `https://api.gopluslabs.io/api/v1/solana/token_security?contract_addresses=${encodeURIComponent(mint)}`
      );
      if (res.status === 429 && attempt === 0) {
        await Bun.sleep(600);
        continue;
      }
      if (!res.ok) return { flags, liveChecked: false, liveError: `GoPlus Solana token_security HTTP ${res.status}` };
      const json = (await res.json()) as { code: number; result?: Record<string, Record<string, any>> };
      if (json.code === 4029 && attempt === 0) {
        await Bun.sleep(600);
        continue;
      }
      const info = json.code === 1 ? json.result?.[mint] : undefined;
      if (!info) return { flags, liveChecked: false, liveError: `GoPlus Solana token_security empty (code=${json.code})` };

      const gpFlags: RiskFlag[] = [];
      if (info.balance_mutable_authority?.status === "1") {
        gpFlags.push({
          code: "GOPLUS_SOL_BALANCE_MUTABLE",
          severity: "CRITICAL",
          message: "GoPlus flags Solana token issuer can arbitrarily mutate holder balances",
        });
      }
      if (info.closable?.status === "1") {
        gpFlags.push({
          code: "GOPLUS_SOL_CLOSABLE_MINT",
          severity: "HIGH",
          message: "GoPlus flags Solana token mint can be closed by issuer",
        });
      }
      if (info.non_transferable === "1") {
        gpFlags.push({
          code: "GOPLUS_SOL_NON_TRANSFERABLE",
          severity: "CRITICAL",
          message: "GoPlus flags Solana token as non-transferable",
        });
      }
      if (info.default_account_state_upgradable?.status === "1") {
        gpFlags.push({
          code: "GOPLUS_SOL_DEFAULT_STATE_UPGRADABLE",
          severity: "HIGH",
          message: "GoPlus flags default token account state can be switched to frozen",
        });
      }

      TOKEN_INTEL_CACHE.set(cacheKey, { expiresAt: Date.now() + GOPLUS_TTL_MS, flags: gpFlags, ok: true });
      return { flags: [...flags, ...gpFlags], liveChecked: true };
    }
    return { flags, liveChecked: false, liveError: "GoPlus Solana token_security rate limited (4029)" };
  } catch (err) {
    return { flags, liveChecked: false, liveError: err instanceof Error ? err.message : String(err) };
  }
}
