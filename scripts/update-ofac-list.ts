#!/usr/bin/env bun
/**
 * Regenerates src/services/ofacSdn.generated.ts from the OFAC SDN digital-currency address lists.
 *
 * Source: https://github.com/0xB10C/ofac-sanctioned-digital-currency-addresses (branch `lists`), which is rebuilt
 * nightly from the U.S. Treasury's official SDN XML. The generated file is committed so the service has a complete
 * sanctions list offline and at startup; re-run this script (e.g. weekly, or in CI) to refresh it:
 *
 *   bun scripts/update-ofac-list.ts
 *
 * Only the address lists are downloaded. Nothing about this project or its users is sent anywhere.
 */
import { resolve } from "node:path";

const BASE = "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists";
const OUT = resolve(import.meta.dir, "..", "src", "services", "ofacSdn.generated.ts");

async function fetchList(file: string): Promise<string[] | null> {
  const res = await fetch(`${BASE}/${file}`, { signal: AbortSignal.timeout(30_000) });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`${file}: HTTP ${res.status}`);
  return (await res.text())
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

// EVM addresses are shared across every EVM chain, so merge every EVM-format list OFAC publishes.
const evmFiles = ["sanctioned_addresses_ETH.txt", "sanctioned_addresses_ARB.txt", "sanctioned_addresses_BSC.txt", "sanctioned_addresses_USDT.txt", "sanctioned_addresses_USDC.txt", "sanctioned_addresses_ETC.txt"];
const evm = new Set<string>();
const sourcesUsed: string[] = [];
for (const f of evmFiles) {
  const list = await fetchList(f);
  if (!list) continue;
  const valid = list.map((a) => a.toLowerCase()).filter((a) => /^0x[0-9a-f]{40}$/.test(a));
  if (valid.length > 0) sourcesUsed.push(`${f} (${valid.length})`);
  valid.forEach((a) => evm.add(a));
}

const solRaw = (await fetchList("sanctioned_addresses_SOL.txt")) ?? [];
const sol = Array.from(new Set(solRaw.filter((a) => /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)))).sort();
if (sol.length > 0) sourcesUsed.push(`sanctioned_addresses_SOL.txt (${sol.length})`);

if (evm.size < 50) {
  throw new Error(`Refusing to write: only ${evm.size} EVM addresses fetched (expected well over 50); upstream may be broken.`);
}

const evmSorted = Array.from(evm).sort();
const today = new Date().toISOString().slice(0, 10);
const body = `// GENERATED FILE — do not edit by hand. Regenerate with: bun scripts/update-ofac-list.ts
//
// OFAC SDN sanctioned digital-currency addresses.
// Source: ${BASE} (rebuilt nightly from the U.S. Treasury's official SDN list)
// Lists merged: ${sourcesUsed.join(", ")}
// Generated: ${today}

export const OFAC_SDN_GENERATED_AT = "${today}";

/** Lowercase EVM addresses (valid on every EVM chain). */
export const OFAC_SDN_EVM_ADDRESSES: ReadonlySet<string> = new Set([
${evmSorted.map((a) => `  "${a}",`).join("\n")}
]);

/** Base58 Solana addresses. */
export const OFAC_SDN_SOLANA_ADDRESSES: ReadonlySet<string> = new Set([
${sol.map((a) => `  "${a}",`).join("\n")}
]);
`;
await Bun.write(OUT, body);
console.log(`wrote ${OUT}`);
console.log(`  EVM addresses: ${evmSorted.length}`);
console.log(`  Solana addresses: ${sol.length}`);
console.log(`  lists: ${sourcesUsed.join(", ")}`);
