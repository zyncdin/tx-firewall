// Review probes: exercise the app the way a paying agent would. Read-only chain calls.
import { encodeFunctionData, parseAbi } from "viem";
import { createApp } from "../src/app.ts";
import { analyzeEvmBytecode, ethGetCode, resolveEvmProxy } from "../src/engines/evm/rpc.ts";

const app = createApp({ enabled: false });
const which = new Set(process.argv.slice(2));
const on = (k: string) => which.size === 0 || which.has(k);

async function post(a: typeof app, path: string, body: unknown, headers: Record<string, string> = {}) {
  const res = await a.request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  let json: any = null;
  const text = await res.text();
  try { json = JSON.parse(text); } catch { json = text.slice(0, 300); }
  return { status: res.status, json };
}

const flags = (j: any) => (j?.riskFlags ?? []).map((f: any) => `${f.code}:${f.severity}`).join(", ");

// A. Does the paywall cover /mcp?
if (on("A")) {
  try {
    const paid = createApp({
      enabled: true,
      basePayTo: "0x1111111111111111111111111111111111111111",
      syncFacilitatorOnStart: false,
    });
    const v1 = await post(paid, "/v1/address/risk", { chain: "base", address: "0x2626664c2603336E57B271c5C0b26F421741e481" });
    const mcp = await post(
      paid,
      "/mcp",
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "address_risk", arguments: { chain: "base", address: "0x2626664c2603336E57B271c5C0b26F421741e481" } } },
      { Accept: "application/json, text/event-stream" }
    );
    console.log("[A] x402 ON  /v1/address/risk status =", v1.status);
    console.log("[A] x402 ON  /mcp tools/call  status =", mcp.status, "| got result:", Boolean(mcp.json?.result?.content?.[0]?.text), "|", String(mcp.json?.result?.content?.[0]?.text ?? JSON.stringify(mcp.json)).slice(0, 120).replace(/\s+/g, " "));
  } catch (e) {
    console.log("[A] error", (e as Error).message);
  }
}

// B. Bounded (non-"unlimited") approval to an unknown spender
if (on("B")) {
  const approve = (amount: bigint) =>
    encodeFunctionData({
      abi: parseAbi(["function approve(address spender, uint256 amount)"]),
      functionName: "approve",
      args: ["0x000000000000000000000000000000000000bEEF", amount],
    });
  for (const [label, amt] of [["1,000,000 USDC", 1_000_000n * 10n ** 6n], ["2^127 (just under 'unlimited' threshold)", 1n << 127n]] as const) {
    const r = await post(app, "/v1/tx/preflight", {
      chain: "base",
      from: "0x000000000000000000000000000000000000dEaD",
      to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      data: approve(amt),
      value: "0",
    });
    console.log(`[B] approve ${label} to unknown 0x..beef ->`, r.json.verdict, "| flags:", flags(r.json) || "(none)");
  }
}

// C. Address risk on publicly sanctioned / known-exploiter EOAs
if (on("C")) {
  for (const [label, chain, address] of [
    ["Ronin bridge exploiter (OFAC SDN, Lazarus)", "ethereum", "0x098B716B8Aaf21512996dC57EB0615e2383E2f96"],
    ["Tornado Cash router (OFAC-listed 2022-2025)", "ethereum", "0xd90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b"],
  ] as const) {
    const r = await post(app, "/v1/address/risk", { chain, address });
    console.log(`[C] ${label} ->`, r.json.verdict, r.json.classification, "| flags:", flags(r.json) || "(none)");
  }
}

// D. token/safety on things that are not tradable tokens
if (on("D")) {
  for (const [label, chain, tokenAddress] of [
    ["Multicall3 (not a token)", "base", "0xcA11bde05977b3631167028862bE2a173976CA11"],
    ["Uniswap SwapRouter02 (not a token)", "base", "0x2626664c2603336E57B271c5C0b26F421741e481"],
  ] as const) {
    const r = await post(app, "/v1/token/safety", { chain, tokenAddress });
    console.log(`[D] ${label} ->`, r.status, r.json.verdict, "| canBuy:", r.json.roundTripSim?.canBuy, "| flags:", flags(r.json) || "(none)", "| ms:", r.json.latencyMs);
  }
}

// E. SELFDESTRUCT byte-scan on well-known contracts
if (on("E")) {
  const list: Array<[string, any, string]> = [
    ["Base WETH", "base", "0x4200000000000000000000000000000000000006"],
    ["Base USDC (impl)", "base", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"],
    ["Base Aerodrome Router", "base", "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43"],
    ["Base Universal Router", "base", "0x6fF5693b99212Da76ad316178A184AB56D299b43"],
    ["Base Permit2", "base", "0x000000000022D473030F116dDEE9F6B43aC78BA3"],
    ["Base Multicall3", "base", "0xcA11bde05977b3631167028862bE2a173976CA11"],
    ["Base AERO", "base", "0x940181a94A35A4569E4529A3CDfB74e38FD98631"],
    ["Base cbBTC (impl)", "base", "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf"],
    ["Eth UniV2 Router", "ethereum", "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D"],
    ["Eth USDT", "ethereum", "0xdAC17F958D2ee523a2206206994597C13D831ec7"],
    ["Eth LINK", "ethereum", "0x514910771AF8Ca656af840dff83E8264EcF986CA"],
    ["Eth Seaport 1.6", "ethereum", "0x0000000000000068F116a894984e2DB1123eB395"],
    ["Eth Safe singleton 1.3", "ethereum", "0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552"],
    ["Eth 1inch v6", "ethereum", "0x111111125421cA6dc452d289314280a0f8842A65"],
    ["Eth Curve 3pool (Vyper)", "ethereum", "0xbEbc44782C7dB0a1A60Cb6fe97d0b483032FF1C7"],
    ["Eth Aave V3 Pool (impl)", "ethereum", "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"],
  ];
  let hit = 0, n = 0;
  for (const [label, chain, addr] of list) {
    try {
      const code = await ethGetCode(chain, addr);
      const proxy = await resolveEvmProxy(chain, addr, code);
      const inspected = proxy.isProxy && proxy.implementation ? await ethGetCode(chain, proxy.implementation) : code;
      const a = analyzeEvmBytecode(inspected);
      n++; if (a.hasSelfdestructOpcode) hit++;
      console.log(`[E] ${label.padEnd(26)} size=${String(a.codeSizeBytes).padStart(6)} selfdestructFlag=${a.hasSelfdestructOpcode}`);
    } catch (e) {
      console.log(`[E] ${label} error: ${(e as Error).message.slice(0, 80)}`);
    }
  }
  console.log(`[E] flagged ${hit}/${n} well-known contracts as containing SELFDESTRUCT`);
}

// F. Blue-chip benchmark: what verdict do widely held, legitimately tradable tokens get?
if (on("F")) {
  const tokens: Array<[string, string, string]> = [
    ["base", "AERO", "0x940181a94A35A4569E4529A3CDfB74e38FD98631"],
    ["base", "DEGEN", "0x4ed4E862860beD51a9570b96d89aF5E1B0Efefed"],
    ["base", "BRETT", "0x532f27101965dd16442E59d40670FaF5eBB142E4"],
    ["base", "VIRTUAL", "0x0b3e328455c4059EEb9e3f84b5543F74E24e7E1b"],
    ["base", "cbBTC", "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf"],
    ["optimism", "OP", "0x4200000000000000000000000000000000000042"],
    ["optimism", "VELO", "0x9560e827aF36c94D2Ac33a39bCE1Fe78631088Db"],
    ["arbitrum", "ARB", "0x912CE59144191C1204E64559FE8253a0e49E6548"],
    ["arbitrum", "GMX", "0xfc5A1A6EB076a2C7aD06eD22C90d7E710E35ad0a"],
    ["ethereum", "PEPE", "0x6982508145454Ce325dDbE47a25d4ec3d2311933"],
    ["ethereum", "LINK", "0x514910771AF9Ca656af840dff83E8264EcF986CA"],
    ["ethereum", "UNI", "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984"],
    ["ethereum", "SHIB", "0x95aD61b0a150d79219dCF64E1E6Cc01f0B64C4cE"],
    ["solana", "BONK", "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263"],
    ["solana", "JUP", "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN"],
    ["solana", "PYUSD", "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo"],
    ["solana", "JitoSOL", "J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn"],
    ["ton", "NOT", "EQAvlWFDxGF2lXm67y4yzC17wYKD9A0guwPkMs1gOsM__NOT"],
    ["ton", "DOGS", "EQCvxJy4eG8hyHBFsZ7eePxrRsUQSFE_jpptRAYBmcG_DOGS"],
  ];
  const tally: Record<string, number> = {};
  for (const [chain, sym, tokenAddress] of tokens) {
    const r = await post(app, "/v1/token/safety", { chain, tokenAddress });
    const v = r.status === 200 ? r.json.verdict : `HTTP_${r.status}`;
    tally[v] = (tally[v] ?? 0) + 1;
    const rt = r.json?.roundTripSim;
    console.log(
      `[F] ${chain.padEnd(8)} ${sym.padEnd(8)} -> ${String(v).padEnd(8)} rt=${rt?.method ?? "-"} buy=${rt?.canBuy} sell=${rt?.canSell} loss=${rt?.roundTripLossBps} dex=${r.json?.market?.dex ?? "-"} liq=${r.json?.market?.liquidityUsd ?? "-"} ms=${r.json?.latencyMs ?? "-"} | ${r.status === 200 ? flags(r.json) || "(none)" : JSON.stringify(r.json).slice(0, 160)}`
    );
  }
  console.log("[F] tally:", JSON.stringify(tally));
}

// G. Repeatability: same token, same request, repeated. A "deterministic" verdict should not flip.
if (on("G")) {
  const runs = 12;
  for (const [sym, tokenAddress] of [["USDC", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"], ["DEGEN", "0x4ed4E862860beD51a9570b96d89aF5E1B0Efefed"]] as const) {
    const seen: Record<string, number> = {};
    const errs = new Set<string>();
    for (let i = 0; i < runs; i++) {
      const r = await post(app, "/v1/token/safety", { chain: "base", tokenAddress });
      const key = r.status === 200 ? `${r.json.verdict}/buy=${r.json.roundTripSim.canBuy}/sell=${r.json.roundTripSim.canSell}` : `HTTP_${r.status}`;
      seen[key] = (seen[key] ?? 0) + 1;
      if (r.json?.roundTripSim?.sellError) errs.add(r.json.roundTripSim.sellError);
      if (r.json?.roundTripSim?.buyError) errs.add(r.json.roundTripSim.buyError);
      if (r.status !== 200) errs.add(JSON.stringify(r.json).slice(0, 140));
    }
    console.log(`[G] ${sym} x${runs}:`, JSON.stringify(seen), errs.size ? `| errors: ${[...errs].join(" || ")}` : "");
  }
}
