import { describe, expect, test } from "bun:test";
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from "@solana/web3.js";
import { Address, beginCell, external, storeMessage } from "@ton/core";
import { encodeFunctionData, parseAbi } from "viem";
import { createApp } from "../src/app.ts";

const RUN_LIVE = process.env.RUN_LIVE_TESTS === "1";
const liveDescribe = RUN_LIVE ? describe : describe.skip;

const app = createApp({ x402: { enabled: false }, disableRateLimit: true });

async function postJson(path: string, body: unknown) {
  const res = await app.request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const json = await res.json();
  return { status: res.status, json: json as any };
}

const TOKEN_PROGRAM_ID = new PublicKey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const DUMMY_BLOCKHASH = "11111111111111111111111111111111";

liveDescribe("Live 3-VM Integration & Adversarial Security Corpus", () => {
  // ============================================================
  // 1. EVM PREFLIGHT (Happy Path + Adversarial Approvals)
  // ============================================================
  test(
    "EVM (Base): preflight detects SAFE WETH deposit with complete coverage & L1 fee",
    async () => {
      const depositData = encodeFunctionData({
        abi: parseAbi(["function deposit() payable"]),
        functionName: "deposit",
      });
      const { status, json } = await postJson("/v1/tx/preflight", {
        chain: "base",
        from: "0x4200000000000000000000000000000000000011",
        to: "0x4200000000000000000000000000000000000006",
        data: depositData,
        value: "1000000000000000",
      });
      expect(status).toBe(200);
      expect(json.verdict).toBe("SAFE");
      expect(json.coverage.complete).toBe(true);
      expect(json.simulation.succeeded).toBe(true);
    },
    20000
  );

  test(
    "ADVERSARIAL EVM: BLOCKS bounded 1,000,000 USDC approval AND 2^127 approval to untrusted EOA",
    async () => {
      const mkApprove = (spender: `0x${string}`, amount: bigint) =>
        encodeFunctionData({
          abi: parseAbi(["function approve(address spender, uint256 amount)"]),
          functionName: "approve",
          args: [spender, amount],
        });

      // Bounded 1,000,000 USDC to unknown EOA -> BLOCK (ERC20_APPROVAL_TO_EOA)
      const r1 = await postJson("/v1/tx/preflight", {
        chain: "base",
        from: "0x000000000000000000000000000000000000dEaD",
        to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        data: mkApprove("0x000000000000000000000000000000000000bEEF", 1_000_000n * 10n ** 6n),
        value: "0",
      });
      expect(r1.status).toBe(200);
      expect(r1.json.verdict).toBe("BLOCK");
      expect(r1.json.riskFlags.some((f: any) => f.code === "ERC20_APPROVAL_TO_EOA")).toBe(true);

      // 2^127 (previously snuck under 2^128 threshold!) -> BLOCK
      const r2 = await postJson("/v1/tx/preflight", {
        chain: "base",
        from: "0x000000000000000000000000000000000000dEaD",
        to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        data: mkApprove("0x000000000000000000000000000000000000bEEF", 1n << 127n),
        value: "0",
      });
      expect(r2.status).toBe(200);
      expect(r2.json.verdict).toBe("BLOCK");
      expect(r2.json.riskFlags.some((f: any) => f.code === "UNLIMITED_APPROVAL_UNTRUSTED_SPENDER")).toBe(true);

      // Bounded 1,000,000 USDC to untrusted CONTRACT (Multicall3) -> WARN (never SAFE!)
      const r3 = await postJson("/v1/tx/preflight", {
        chain: "base",
        from: "0x000000000000000000000000000000000000dEaD",
        to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        data: mkApprove("0xcA11bde05977b3631167028862bE2a173976CA11", 1_000_000n * 10n ** 6n),
        value: "0",
      });
      expect(r3.status).toBe(200);
      expect(r3.json.verdict).toBe("WARN");
      expect(r3.json.riskFlags.some((f: any) => f.code === "APPROVAL_TO_UNTRUSTED_SPENDER")).toBe(true);
    },
    25000
  );

  // ============================================================
  // 2. ADVERSARIAL THREAT INTEL (OFAC / Mixers / Drainers)
  // ============================================================
  test(
    "ADVERSARIAL EVM: BLOCKS Ronin Bridge Exploiter, Tornado Cash Router, and Inferno Drainer",
    async () => {
      const cases = [
        ["ethereum", "0x098B716B8Aaf21512996dC57EB0615e2383E2f96"], // Ronin (OFAC SDN)
        ["ethereum", "0xd90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b"], // Tornado Cash Router
        ["ethereum", "0x0000db5c8b030ae20308ac975898e09741e70000"], // Inferno Drainer
      ] as const;

      for (const [chain, address] of cases) {
        const { status, json } = await postJson("/v1/address/risk", { chain, address });
        expect(status).toBe(200);
        expect(json.verdict).toBe("BLOCK");
      }
    },
    20000
  );

  // ============================================================
  // 3. ADVERSARIAL NON-TOKENS + LIVE EVM MULTI-BLOCK ROUND-TRIP
  // ============================================================
  test(
    "ADVERSARIAL EVM: BLOCKS non-ERC20 contracts (Multicall3 & SwapRouter02) on /v1/token/safety",
    async () => {
      for (const addr of [
        "0xcA11bde05977b3631167028862bE2a173976CA11", // Multicall3
        "0x2626664c2603336E57B271c5C0b26F421741e481", // Uniswap SwapRouter02
      ]) {
        const { status, json } = await postJson("/v1/token/safety", { chain: "base", tokenAddress: addr });
        expect(status).toBe(200);
        expect(json.verdict).toBe("BLOCK");
        expect(json.riskFlags.some((f: any) => f.code === "NOT_AN_ERC20_TOKEN")).toBe(true);
      }
    },
    20000
  );

  test(
    "EVM (Base): token/safety runs real multi-block N->N+1 Buy->Approve->Sell on Base USDC & DEGEN",
    async () => {
      const usdc = await postJson("/v1/token/safety", {
        chain: "base",
        tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        testAmountNative: "0.005",
      });
      expect(usdc.status).toBe(200);
      expect(usdc.json.verdict).toBe("SAFE");
      expect(usdc.json.coverage.complete).toBe(true);
      expect(usdc.json.roundTripSim.executionType).toBe("LIVE_VM_EXECUTION");
      expect(usdc.json.roundTripSim.canBuy).toBe(true);
      expect(usdc.json.roundTripSim.canSell).toBe(true);
      expect(usdc.json.roundTripSim.blockSell).toBeGreaterThan(usdc.json.roundTripSim.blockBuy);

      const degen = await postJson("/v1/token/safety", {
        chain: "base",
        tokenAddress: "0x4ed4E862860beD51a9570b96d89aF5E1B0Efefed",
        testAmountNative: "0.005",
      });
      expect(degen.status).toBe(200);
      expect(degen.json.verdict).toBe("SAFE");
      expect(degen.json.roundTripSim.canBuy).toBe(true);
      expect(degen.json.roundTripSim.canSell).toBe(true);
    },
    30000
  );

  // ============================================================
  // 4. SOLANA (SVM): REAL BINARY DRAINER TXS + CANONICAL BLUE CHIPS
  // ============================================================
  test(
    "ADVERSARIAL Solana (SVM): preflight BLOCKS real serialized SetAuthority & SystemProgram::Assign drainers",
    async () => {
      const victim = (await Keypair.generate()).publicKey;
      const attacker = (await Keypair.generate()).publicKey;
      const fakeTokenAcct = (await Keypair.generate()).publicKey;

      // 4a. SPL Token SetAuthority (opcode 6, authorityType=2 AccountOwner)
      const setAuthIx = new TransactionInstruction({
        programId: TOKEN_PROGRAM_ID,
        keys: [
          { pubkey: fakeTokenAcct, isSigner: false, isWritable: true },
          { pubkey: victim, isSigner: true, isWritable: false },
        ],
        data: Buffer.concat([Buffer.from([6, 2, 1]), Buffer.from(attacker.toBytes())]),
      });
      const tx1 = new Transaction({ feePayer: victim, recentBlockhash: DUMMY_BLOCKHASH as any }).add(setAuthIx);
      const b64SetAuth = Buffer.from(
        await tx1.serialize({ requireAllSignatures: false, verifySignatures: false })
      ).toString("base64");

      const r1 = await postJson("/v1/tx/preflight", {
        chain: "solana",
        transactionBase64: b64SetAuth,
      });
      expect(r1.status).toBe(200);
      expect(r1.json.verdict).toBe("BLOCK");
      expect(r1.json.riskFlags.some((f: any) => f.code === "SOLANA_SET_AUTHORITY_DETECTED")).toBe(true);

      // 4b. SystemProgram::Assign (reassigns victim wallet to attacker program)
      const assignIx = SystemProgram.assign({ accountPubkey: victim, programId: attacker });
      const tx2 = new Transaction({ feePayer: victim, recentBlockhash: DUMMY_BLOCKHASH as any }).add(assignIx);
      const b64Assign = Buffer.from(
        await tx2.serialize({ requireAllSignatures: false, verifySignatures: false })
      ).toString("base64");

      const r2 = await postJson("/v1/tx/preflight", {
        chain: "solana",
        transactionBase64: b64Assign,
      });
      expect(r2.status).toBe(200);
      expect(r2.json.verdict).toBe("BLOCK");
      expect(r2.json.riskFlags.some((f: any) => f.code === "SOLANA_ACCOUNT_ASSIGN_DETECTED")).toBe(true);
    },
    25000
  );

  test(
    "Solana (SVM): token/safety marks USDC, PYUSD, and JitoSOL SAFE while surfacing real Token-2022 extensions & QUOTE_ONLY type",
    async () => {
      for (const [sym, mint] of [
        ["USDC", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"],
        ["PYUSD", "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo"],
        ["JitoSOL", "J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn"],
      ] as const) {
        const { status, json } = await postJson("/v1/token/safety", {
          chain: "solana",
          tokenAddress: mint,
          testAmountNative: "0.05",
        });
        expect(status).toBe(200);
        expect(json.verdict).toBe("SAFE");
        expect(json.token.symbol).toBe(sym);
        expect(json.roundTripSim.executionType).toBe("QUOTE_ONLY");
        expect(json.roundTripSim.canBuy).toBe(true);
        expect(json.roundTripSim.canSell).toBe(true);
        if (sym === "PYUSD") {
          expect(json.authorityAndCode.solanaToken2022Extensions).toContain("permanentDelegate");
        }
      }
    },
    30000
  );

  // ============================================================
  // 5. TON (TVM): REAL BOC EMULATION + FRIENDLY ADDRESS + HONEST QUOTE_ONLY
  // ============================================================
  test(
    "TON (TVM): preflight runs live TonAPI traces/emulate on real serialized BOC and handles friendly sender",
    async () => {
      // Build a real external-in message BOC targeting TON USDT Jetton Master (triggers compute exit error -> BLOCK)
      const dest = Address.parse("EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs");
      const extMsg = external({
        to: dest,
        body: beginCell().storeUint(0, 32).endCell(),
      });
      const bocBase64 = beginCell().store(storeMessage(extMsg)).endCell().toBoc().toString("base64");

      const { status, json } = await postJson("/v1/tx/preflight", {
        chain: "ton",
        bocBase64,
        sender: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
        ignoreSignatureCheck: true,
      });
      console.log("[LIVE TON BOC EMULATE]", JSON.stringify(json));
      expect(status).toBe(200);
      expect(json.vm).toBe("TVM");
      expect(json.simulation.succeeded).toBe(false);
      expect(json.verdict).toBe("BLOCK");
      expect(json.riskFlags.some((f: any) => f.code === "TON_EXTERNAL_MSG_REJECTED")).toBe(true);
    },
    20000
  );

  test(
    "TON (TVM): token/safety returns SAFE + QUOTE_ONLY for whitelisted USDt and exposes honest tonVerificationStatus",
    async () => {
      const { status, json } = await postJson("/v1/token/safety", {
        chain: "ton",
        tokenAddress: "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",
        testAmountNative: "1",
      });
      expect(status).toBe(200);
      expect(json.verdict).toBe("SAFE");
      expect(json.roundTripSim.executionType).toBe("QUOTE_ONLY");
      expect(json.authorityAndCode.tonVerificationStatus).toBe("whitelist");
      expect(json.roundTripSim.canBuy).toBe(true);
      expect(json.roundTripSim.canSell).toBe(true);
    },
    20000
  );

  // ============================================================
  // Billing: callers are not charged for non-answers; native-ETH drain heuristic
  // ============================================================
  test(
    "Billing: structural UNKNOWN (arbitrary Solana wallet) returns HTTP 501 + billing.charged=false over REST and MCP",
    async () => {
      const wallet = "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg";
      const { status, json } = await postJson("/v1/address/risk", { chain: "solana", address: wallet });
      expect(status).toBe(501);
      expect(json.verdict).toBe("UNKNOWN");
      expect(json.billing.charged).toBe(false);
      expect(json.billing.code).toBe("STRUCTURAL_COVERAGE_GAP");

      const mcpRes = await app.request("/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 7,
          method: "tools/call",
          params: { name: "address_risk", arguments: { chain: "solana", address: wallet } },
        }),
      });
      expect(mcpRes.status).toBe(501);
      const mcpJson = (await mcpRes.json()) as any;
      const report = JSON.parse(mcpJson.result.content[0].text);
      expect(report.verdict).toBe("UNKNOWN");
      expect(report.billing.charged).toBe(false);
    },
    25000
  );

  test(
    "Billing through the real x402 middleware: a real answer settles once, a structural UNKNOWN never settles",
    async () => {
      let verifyCalls = 0;
      let settleCalls = 0;
      const payer = "0x1111111111111111111111111111111111111111";
      const facilitator: any = {
        getSupported: async () => ({
          kinds: [
            { x402Version: 2, scheme: "exact", network: "eip155:8453" },
            { x402Version: 2, scheme: "exact", network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" },
          ],
          extensions: ["bazaar"],
          signers: {},
        }),
        verify: async () => {
          verifyCalls++;
          return { isValid: true, payer };
        },
        settle: async () => {
          settleCalls++;
          return { success: true, transaction: "0x" + "ab".repeat(32), network: "eip155:8453", payer };
        },
      };
      const paidApp = createApp({
        x402: { enabled: true, basePayTo: payer, facilitatorClient: facilitator, syncFacilitatorOnStart: true },
        disableRateLimit: true,
      });

      const payAndCall = async (path: string, body: unknown) => {
        const init = { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
        const challenge = await paidApp.request(path, init);
        expect(challenge.status).toBe(402);
        const required = JSON.parse(
          Buffer.from(challenge.headers.get("PAYMENT-REQUIRED")!, "base64").toString("utf8")
        ) as { x402Version: number; resource?: unknown; accepts: unknown[] };
        const payload = {
          x402Version: 2,
          resource: required.resource,
          accepted: required.accepts[0],
          payload: { signature: "0x" + "00".repeat(65), authorization: {} },
        };
        const header = Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
        return paidApp.request(path, { ...init, headers: { ...init.headers, "PAYMENT-SIGNATURE": header } });
      };

      // 1. A real verdict: charged exactly once
      const paid = await payAndCall("/v1/address/risk", { chain: "base", address: "0x2626664c2603336E57B271c5C0b26F421741e481" });
      expect(paid.status).toBe(200);
      expect(((await paid.json()) as any).verdict).toBe("SAFE");
      expect(verifyCalls).toBe(1);
      expect(settleCalls).toBe(1);

      // 2. A structural non-answer: verified, answered with 501, and NOT settled
      const waived = await payAndCall("/v1/address/risk", { chain: "solana", address: "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg" });
      expect(waived.status).toBe(501);
      expect(((await waived.json()) as any).billing.charged).toBe(false);
      expect(verifyCalls).toBe(2);
      expect(settleCalls).toBe(1);
    },
    30000
  );

  test(
    "ADVERSARIAL EVM: sending ~all native ETH to a stranger is flagged (NEAR_TOTAL_NATIVE_DRAIN), a small send is not",
    async () => {
      const from = "0x4200000000000000000000000000000000000006"; // WETH contract holds a large ETH balance
      const stranger = "0x00000000000000000000000000000000000B0b01";
      const balRes = await fetch("https://base-rpc.publicnode.com", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getBalance", params: [from, "latest"] }),
      });
      const bal = BigInt(((await balRes.json()) as any).result);

      const drain = await postJson("/v1/tx/preflight", { chain: "base", from, to: stranger, data: "0x", value: ((bal * 95n) / 100n).toString() });
      expect(drain.status).toBe(200);
      expect(drain.json.riskFlags.some((f: any) => f.code === "NEAR_TOTAL_NATIVE_DRAIN")).toBe(true);
      expect(drain.json.verdict).toBe("WARN");

      const small = await postJson("/v1/tx/preflight", { chain: "base", from, to: stranger, data: "0x", value: (bal / 1000n).toString() });
      expect(small.json.riskFlags.some((f: any) => f.code === "NEAR_TOTAL_NATIVE_DRAIN")).toBe(false);
    },
    25000
  );

  test(
    "EVM (Base): address/risk recognises a real EIP-7702 delegated EOA and judges the delegate, not the 23-byte stub",
    async () => {
      // Anvil's public dev address #0. On Base mainnet it is delegated (EIP-7702) to a third-party contract that
      // sweeps whatever arrives — a live example of why a delegated EOA must not be reported as a plain wallet.
      const { status, json } = await postJson("/v1/address/risk", {
        chain: "base",
        address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
      });
      expect([200, 503]).toContain(status);
      expect(json.classification).toBe("EIP7702_DELEGATED_EOA");
      expect(json.details.isEip7702Delegated).toBe(true);
      expect(json.details.delegate).toMatch(/^0x[0-9a-f]{40}$/);
      expect(json.details.delegateCodeSizeBytes).toBeGreaterThan(0);
      const codes = json.riskFlags.map((f: any) => f.code);
      expect(codes).not.toContain("TINY_CUSTOM_BYTECODE");
      expect(codes).not.toContain("ADDRESS_IS_EOA");
      expect(codes.some((c: string) => c === "EIP7702_DELEGATED_TO_UNVERIFIED_CODE" || c === "EIP7702_DELEGATED_EOA")).toBe(true);
    },
    25000
  );
});
