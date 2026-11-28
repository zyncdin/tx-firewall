import { describe, expect, test } from "bun:test";
import { encodeFunctionData, parseAbi } from "viem";
import { createApp } from "../src/app.ts";

const RUN_LIVE = process.env.RUN_LIVE_TESTS === "1";
const liveDescribe = RUN_LIVE ? describe : describe.skip;

const app = createApp({ enabled: false });

async function postJson(path: string, body: unknown) {
  const res = await app.request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const json = await res.json();
  return { status: res.status, json: json as any };
}

liveDescribe("Live 3-VM Integration Tests (Base EVM + Solana SVM + TON TVM)", () => {
  test(
    "EVM (Base): preflight detects SAFE WETH deposit & computes gas + L1 fee",
    async () => {
      const depositData = encodeFunctionData({
        abi: parseAbi(["function deposit() payable"]),
        functionName: "deposit",
      });
      // Use a funded address (or Base sequencer fee vault / large WETH holder)
      const { status, json } = await postJson("/v1/tx/preflight", {
        chain: "base",
        from: "0x4200000000000000000000000000000000000011",
        to: "0x4200000000000000000000000000000000000006",
        data: depositData,
        value: "1000000000000000", // 0.001 ETH
      });
      console.log("[LIVE EVM WETH.deposit]", JSON.stringify(json));
      expect(status).toBe(200);
      expect(json.vm).toBe("EVM");
      expect(json.simulation.succeeded).toBe(true);
      expect(json.verdict).toBe("SAFE");
      expect(Number(json.simulation.blockNumber)).toBeGreaterThan(10_000_000);
    },
    20000
  );

  test(
    "EVM (Base): preflight BLOCKS unlimited USDC approval to untrusted spender",
    async () => {
      const maxApprove = encodeFunctionData({
        abi: parseAbi(["function approve(address spender, uint256 amount)"]),
        functionName: "approve",
        args: ["0x000000000000000000000000000000000000bEEF", (1n << 256n) - 1n],
      });
      const { status, json } = await postJson("/v1/tx/preflight", {
        chain: "base",
        from: "0x000000000000000000000000000000000000dEaD",
        to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        data: maxApprove,
        value: "0",
      });
      console.log("[LIVE EVM MAX APPROVE]", JSON.stringify(json));
      expect(status).toBe(200);
      expect(json.verdict).toBe("BLOCK");
      expect(json.riskFlags.some((f: any) => f.code === "UNLIMITED_APPROVAL_UNTRUSTED_SPENDER")).toBe(true);
    },
    20000
  );

  test(
    "EVM (Base): token/safety runs real multi-block N->N+1 Buy->Approve->Sell on Base USDC",
    async () => {
      const { status, json } = await postJson("/v1/token/safety", {
        chain: "base",
        tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        testAmountNative: "0.005",
      });
      console.log("[LIVE EVM BASE USDC SAFETY]", JSON.stringify(json));
      expect(status).toBe(200);
      expect(json.vm).toBe("EVM");
      expect(json.verdict).toBe("SAFE");
      expect(json.token.symbol).toBe("USDC");
      expect(json.roundTripSim.attempted).toBe(true);
      expect(json.roundTripSim.canBuy).toBe(true);
      expect(json.roundTripSim.canSell).toBe(true);
      expect(json.roundTripSim.roundTripLossBps).toBeLessThan(200);
      expect(json.roundTripSim.blockSell).toBeGreaterThan(json.roundTripSim.blockBuy);
    },
    25000
  );

  test(
    "EVM (Base): address/risk classifies Uniswap SwapRouter02 as KNOWN_ROUTER",
    async () => {
      const { status, json } = await postJson("/v1/address/risk", {
        chain: "base",
        address: "0x2626664c2603336E57B271c5C0b26F421741e481",
      });
      console.log("[LIVE EVM ADDRESS RISK]", JSON.stringify(json));
      expect(status).toBe(200);
      expect(json.classification).toBe("KNOWN_ROUTER");
      expect(json.verdict).toBe("SAFE");
    },
    15000
  );

  test(
    "Solana (SVM): token/safety inspects SPL USDC Mint + runs Jupiter round-trip",
    async () => {
      const { status, json } = await postJson("/v1/token/safety", {
        chain: "solana",
        tokenAddress: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        testAmountNative: "0.05",
      });
      console.log("[LIVE SOLANA USDC SAFETY]", JSON.stringify(json));
      expect(status).toBe(200);
      expect(json.vm).toBe("SVM");
      expect(json.verdict).toBe("SAFE");
      expect(json.token.symbol).toBe("USDC");
      expect(json.token.standard).toBe("SPL");
      expect(json.token.decimals).toBe(6);
      expect(json.roundTripSim.attempted).toBe(true);
      expect(json.roundTripSim.canBuy).toBe(true);
      expect(json.roundTripSim.canSell).toBe(true);
      expect(json.roundTripSim.roundTripLossBps).toBeLessThan(200);
    },
    20000
  );

  test(
    "TON (TVM): token/safety inspects TON USDT Jetton + runs STON.fi round-trip",
    async () => {
      const { status, json } = await postJson("/v1/token/safety", {
        chain: "ton",
        tokenAddress: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
        testAmountNative: "1",
      });
      console.log("[LIVE TON USDT SAFETY]", JSON.stringify(json));
      expect(status).toBe(200);
      expect(json.vm).toBe("TVM");
      expect(json.token.standard).toBe("TEP-74 Jetton");
      expect(json.token.symbol).toMatch(/USD/i);
      expect(json.roundTripSim.attempted).toBe(true);
      expect(json.roundTripSim.canBuy).toBe(true);
      expect(json.roundTripSim.canSell).toBe(true);
      expect(json.roundTripSim.roundTripLossBps).toBeLessThan(300);
    },
    20000
  );

  test(
    "TON (TVM): address/risk inspects live TON USDT Jetton Master account",
    async () => {
      const { status, json } = await postJson("/v1/address/risk", {
        chain: "ton",
        address: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
      });
      console.log("[LIVE TON ADDRESS RISK]", JSON.stringify(json));
      expect(status).toBe(200);
      expect(json.vm).toBe("TVM");
      expect(json.details.status).toBe("active");
      expect(json.verdict).toBe("SAFE");
    },
    15000
  );
});
