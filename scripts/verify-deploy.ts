#!/usr/bin/env bun
/**
 * Post-deployment verification script for Railway (or any HTTPS host).
 *
 * Usage:
 *   bun scripts/verify-deploy.ts https://api.yourdomain.com
 *
 * Optional real Base USDC x402 payment test ($0.005 on /v1/address/risk):
 *   VERIFY_WALLET_PRIVATE_KEY=0x... bun scripts/verify-deploy.ts https://api.yourdomain.com --pay
 */
import { x402Client, x402HTTPClient } from "@x402/core/client";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

const args = process.argv.slice(2);
const baseUrl = (args.find((a) => !a.startsWith("--")) ?? "").replace(/\/+$/, "");
const runRealPayment = args.includes("--pay");

if (!baseUrl || !/^https?:\/\//i.test(baseUrl)) {
  console.error("Usage: bun scripts/verify-deploy.ts <https://your-railway-url> [--pay]");
  process.exit(1);
}

let failures = 0;
function pass(label: string, detail = "") {
  console.log(`  [PASS] ${label}${detail ? ` — ${detail}` : ""}`);
}
function fail(label: string, detail = "") {
  failures++;
  console.error(`  [FAIL] ${label}${detail ? ` — ${detail}` : ""}`);
}

console.log(`\nVerifying TxFirewall deployment at ${baseUrl}\n`);

// 1. Health & x402 status
const healthRes = await fetch(`${baseUrl}/health`);
const health = (await healthRes.json().catch(() => null)) as any;
if (healthRes.ok && health?.status === "ok") {
  pass("GET /health", `x402Enabled=${health.x402Enabled}`);
} else {
  fail("GET /health", `HTTP ${healthRes.status}`);
}

const x402Enabled = Boolean(health?.x402Enabled);

// 2. Discovery endpoints + PUBLIC_BASE_URL hygiene
for (const path of ["/", "/openapi.json", "/llms.txt", "/.well-known/x402.json"]) {
  const res = await fetch(`${baseUrl}${path}`);
  const text = await res.text();
  if (!res.ok) {
    fail(`GET ${path}`, `HTTP ${res.status}`);
  } else if (/localhost:4020/i.test(text) && !/localhost/i.test(baseUrl)) {
    fail(`GET ${path}`, "PUBLIC_BASE_URL is still pointing to localhost:4020 — set PUBLIC_BASE_URL in Railway variables!");
  } else {
    pass(`GET ${path}`, `HTTP ${res.status}`);
  }

  if (path === "/openapi.json" && res.ok) {
    try {
      const spec = JSON.parse(text) as any;
      const email = spec?.info?.contact?.email;
      const freeOps = [
        ["GET /v1/attester", spec?.paths?.["/v1/attester"]?.get],
        ["GET /v1/watch/lease/{id}", spec?.paths?.["/v1/watch/lease/{id}"]?.get],
        ["POST /v1/watch/lease/{id}/check", spec?.paths?.["/v1/watch/lease/{id}/check"]?.post],
      ] as const;
      const missingSecurity = freeOps
        .filter(([, op]) => !Array.isArray(op?.security) || op.security.length !== 0)
        .map(([label]) => label);
      if (typeof email === "string" && email.includes("@") && missingSecurity.length === 0) {
        pass("OpenAPI x402 discovery metadata", `contact=${email}, free routes have security:[]`);
      } else {
        fail(
          "OpenAPI x402 discovery metadata",
          `contact=${email ?? "missing"}, missing security:[] on [${missingSecurity.join(", ")}]`
        );
      }
    } catch {
      fail("OpenAPI x402 discovery metadata", "invalid JSON");
    }
  }
}

// 2b. Favicon check (required by x402 directories)
const favRes = await fetch(`${baseUrl}/favicon.ico`);
const favBytes = new Uint8Array(await favRes.arrayBuffer());
const isIcoMagic =
  favBytes.length >= 22 && favBytes[0] === 0 && favBytes[1] === 0 && favBytes[2] === 1 && favBytes[3] === 0;
if (favRes.ok && isIcoMagic) {
  pass(
    "GET /favicon.ico",
    `HTTP ${favRes.status}, ${favBytes.length} bytes, type=${favRes.headers.get("content-type")}, corp=${favRes.headers.get("cross-origin-resource-policy")}`
  );
} else {
  fail("GET /favicon.ico", `HTTP ${favRes.status}, len=${favBytes.length}, validIco=${isIcoMagic}`);
}

// 3. Attester check (must NOT be ephemeral dev key when live!)
const attRes = await fetch(`${baseUrl}/v1/attester`);
const att = (await attRes.json().catch(() => null)) as any;
if (!attRes.ok || !att?.attesterAddress) {
  fail("GET /v1/attester", `HTTP ${attRes.status}`);
} else if (att.ephemeralDevKey && x402Enabled) {
  fail("GET /v1/attester", `ephemeralDevKey=true in production! Set ATTESTER_PRIVATE_KEY.`);
} else {
  pass("GET /v1/attester", `attester=${att.attesterAddress} (ephemeral=${att.ephemeralDevKey})`);
}

// 4. MCP free discovery (tools/list) + batch rejection (400)
const mcpHeaders = {
  "Content-Type": "application/json",
  Accept: "application/json, text/event-stream",
};
const listRes = await fetch(`${baseUrl}/mcp`, {
  method: "POST",
  headers: mcpHeaders,
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
});
if (listRes.status === 200) {
  pass("POST /mcp (tools/list)", "HTTP 200 (free discovery)");
} else {
  fail("POST /mcp (tools/list)", `expected 200, got ${listRes.status}`);
}

const batchRes = await fetch(`${baseUrl}/mcp`, {
  method: "POST",
  headers: mcpHeaders,
  body: JSON.stringify([
    { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "address_risk", arguments: {} } },
  ]),
});
if (batchRes.status === 400) {
  pass("POST /mcp (batch array)", "HTTP 400 (batch bypass blocked)");
} else {
  fail("POST /mcp (batch array)", `expected 400, got ${batchRes.status}`);
}

// 5. Paywall verification (when X402_ENABLED=true)
if (x402Enabled) {
  const gatedChecks: Array<[string, Record<string, unknown>, Record<string, string>?]> = [
    ["/v1/address/risk", { chain: "base", address: "0x2626664c2603336E57B271c5C0b26F421741e481" }],
    ["/v1/tx/preflight", { chain: "base", from: "0x000000000000000000000000000000000000dEaD", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x", value: "0" }],
    ["/v1/tx/bind", { chain: "base", from: "0x000000000000000000000000000000000000dEaD", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x", value: "0" }],
    ["/v1/watch/lease", { kind: "approval", chain: "base", wallet: "0x000000000000000000000000000000000000dEaD", tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", spender: "0x2626664c2603336E57B271c5C0b26F421741e481" }],
    [
      "/mcp",
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "address_risk", arguments: { chain: "base", address: "0x2626664c2603336E57B271c5C0b26F421741e481" } } },
      mcpHeaders,
    ],
  ];

  for (const [path, body, extraHeaders] of gatedChecks) {
    const res = await fetch(`${baseUrl}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...extraHeaders },
      body: JSON.stringify(body),
    });
    const hdr = res.headers.get("PAYMENT-REQUIRED");
    let httpsOk = true;
    let resourceUrl = "";
    if (hdr && baseUrl.startsWith("https://")) {
      try {
        const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8")) as any;
        resourceUrl = String(decoded?.resource?.url ?? "");
        if (resourceUrl && !resourceUrl.startsWith("https://")) httpsOk = false;
      } catch {
        httpsOk = false;
      }
    }
    if (res.status === 402 && Boolean(hdr) && httpsOk) {
      pass(`POST ${path} (unpaid)`, `HTTP 402 + PAYMENT-REQUIRED${resourceUrl ? ` (${resourceUrl})` : ""}`);
    } else {
      fail(
        `POST ${path} (unpaid)`,
        `HTTP ${res.status}, header=${Boolean(hdr)}, resource.url=${resourceUrl || "missing"}`
      );
    }
  }
} else {
  console.log("  [WARN] X402_ENABLED=false on target — skipping 402 paywall assertions.");
}

// 6. Optional live $0.005 Base USDC x402 end-to-end payment test
if (runRealPayment) {
  const pk = (process.env.VERIFY_WALLET_PRIVATE_KEY ?? "").trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(pk)) {
    fail("Real x402 payment (--pay)", "Set VERIFY_WALLET_PRIVATE_KEY=0x... funded with >= $0.01 Base USDC");
  } else {
    const account = privateKeyToAccount(pk as Hex);
    const core = new x402Client().register("eip155:8453", new ExactEvmScheme(account));
    const httpClient = new x402HTTPClient(core);

    const payloadBody = JSON.stringify({
      chain: "base",
      address: "0x2626664c2603336E57B271c5C0b26F421741e481",
    });

    const first = await fetch(`${baseUrl}/v1/address/risk`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: payloadBody,
    });

    if (first.status !== 402) {
      fail("Real x402 payment (--pay)", `Expected initial 402 challenge, got HTTP ${first.status}`);
    } else {
      const errBody = await first.json().catch(() => undefined);
      const paymentReq = httpClient.getPaymentRequiredResponse((n) => first.headers.get(n), errBody);
      const signedPayload = await httpClient.createPaymentPayload(paymentReq);
      const payHeaders = httpClient.encodePaymentSignatureHeader(signedPayload);

      const paid = await fetch(`${baseUrl}/v1/address/risk`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...payHeaders },
        body: payloadBody,
      });
      const paidJson = (await paid.json().catch(() => null)) as any;
      const receipt = paid.headers.get("PAYMENT-RESPONSE") ?? paid.headers.get("X-PAYMENT-RESPONSE");

      if (paid.status === 200 && paidJson?.verdict === "SAFE" && receipt) {
        pass(
          "Real Base USDC x402 settlement ($0.005)",
          `payer=${account.address}, verdict=${paidJson.verdict}, PAYMENT-RESPONSE present`
        );
      } else {
        fail(
          "Real x402 payment (--pay)",
          `HTTP ${paid.status}, receipt=${Boolean(receipt)}, body=${JSON.stringify(paidJson).slice(0, 200)}`
        );
      }
    }
  }
}

console.log("");
if (failures > 0) {
  console.error(`Deployment verification FAILED (${failures} issue(s)).`);
  process.exit(1);
}
console.log("All deployment checks PASSED.");
