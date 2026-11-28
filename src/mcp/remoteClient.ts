import { x402Client, x402HTTPClient } from "@x402/core/client";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { CAIP2_BASE } from "../config.ts";
import {
  filterAcceptablePayments,
  isSafePaymentEndpoint,
  resolveMaxPaymentAtomic,
  type PaymentOption,
} from "./paymentPolicy.ts";

/**
 * Paying HTTP client used by the stdio MCP server (src/mcp/stdio.ts).
 *
 * Kept separate from the stdio entrypoint so the full pay-and-retry path can be exercised end to end in tests
 * (test/fork-e2e.live.test.ts drives it against a real x402 facilitator settling real USDC on a local fork).
 *
 * The wallet key is only ever used for Base USDC `exact` payments at or below the configured ceiling, and only
 * against HTTPS endpoints (plain HTTP is tolerated for localhost development).
 */
export interface RemoteCallerOptions {
  /** Base URL of the hosted TxFirewall API */
  baseUrl: string;
  /** Optional EVM private key (0x + 64 hex) used to auto-sign x402 challenges */
  walletPrivateKey?: string;
  /** Ceiling per auto-signed payment in USDC (decimal string, default 0.05) */
  maxPaymentUsdc?: string;
  /** Optional pre-signed PAYMENT-SIGNATURE header value */
  paymentHeader?: string;
  /** Injectable fetch (tests) */
  fetchImpl?: typeof fetch;
}

/** Shape accepted by the MCP SDK as a tool result (index signature required by its CallToolResult type). */
export type ToolTextResult = {
  [key: string]: unknown;
  isError?: boolean;
  content: Array<{ type: "text"; text: string }>;
};

const errorResult = (text: string): ToolTextResult => ({ isError: true, content: [{ type: "text", text }] });

export function createRemoteCaller(opts: RemoteCallerOptions) {
  const baseUrl = opts.baseUrl.replace(/\/+$/, "");
  const maxPaymentAtomic = resolveMaxPaymentAtomic(opts.maxPaymentUsdc);
  const doFetch = opts.fetchImpl ?? fetch;

  let cachedHttpClient: x402HTTPClient | null = null;
  function getX402HttpClient(): x402HTTPClient | null {
    if (cachedHttpClient) return cachedHttpClient;
    const pk = (opts.walletPrivateKey ?? "").trim();
    if (!pk || !/^0x[0-9a-fA-F]{64}$/.test(pk)) return null;
    const account = privateKeyToAccount(pk as Hex);
    const coreClient = new x402Client().register(CAIP2_BASE, new ExactEvmScheme(account));
    cachedHttpClient = new x402HTTPClient(coreClient);
    return cachedHttpClient;
  }

  return async function callRemoteEndpoint(path: string, body: Record<string, unknown>): Promise<ToolTextResult> {
    const url = `${baseUrl}${path}`;
    const baseHeaders: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (opts.paymentHeader) {
      baseHeaders["PAYMENT-SIGNATURE"] = opts.paymentHeader;
    }

    let res = await doFetch(url, { method: "POST", headers: baseHeaders, body: JSON.stringify(body) });

    // Automatically negotiate & pay an x402 v2 challenge when a wallet key is configured
    if (res.status === 402) {
      const x402Http = getX402HttpClient();
      if (x402Http) {
        try {
          const challenge = res;
          const errBody = await challenge.json().catch(() => undefined);
          const paymentRequired = x402Http.getPaymentRequiredResponse((name) => challenge.headers.get(name), errBody);

          // Never sign whatever the server asks for: Base USDC only, HTTPS only, and under the configured ceiling
          if (!isSafePaymentEndpoint(baseUrl)) {
            return errorResult(
              `Refusing to auto-pay: TX_FIREWALL_URL (${baseUrl}) is not HTTPS. A wallet key is only used against HTTPS endpoints (or localhost).`
            );
          }
          const { acceptable, refusal } = filterAcceptablePayments(
            (paymentRequired as { accepts?: PaymentOption[] }).accepts,
            maxPaymentAtomic
          );
          if (refusal) return errorResult(refusal);

          const paymentPayload = await x402Http.createPaymentPayload({
            ...paymentRequired,
            accepts: acceptable,
          } as typeof paymentRequired);
          const paymentHeaders = x402Http.encodePaymentSignatureHeader(paymentPayload);

          res = await doFetch(url, {
            method: "POST",
            headers: { ...baseHeaders, ...paymentHeaders },
            body: JSON.stringify(body),
          });
        } catch (err) {
          return errorResult(`x402 auto-payment failed: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    }

    const text = await res.text();
    if (res.status === 402) {
      const paymentRequired = res.headers.get("PAYMENT-REQUIRED") ?? res.headers.get("X-PAYMENT-REQUIRED");
      return errorResult(
        JSON.stringify(
          {
            status: 402,
            error: "x402 Payment Required",
            endpoint: url,
            paymentRequiredHeader: paymentRequired,
            body: text,
            hint: "Set TX_FIREWALL_WALLET_PRIVATE_KEY (Base USDC wallet) to auto-pay x402 challenges, or pass TX_FIREWALL_PAYMENT_HEADER.",
          },
          null,
          2
        )
      );
    }

    // 501 / 503 with `billing.charged === false` is an uncharged UNKNOWN report, not a transport failure:
    // hand the report to the agent as a normal result so it can read the verdict and the reason.
    if (res.status === 501 || res.status === 503) {
      try {
        const parsed = JSON.parse(text) as { billing?: { charged?: boolean } };
        if (parsed.billing?.charged === false) {
          return { content: [{ type: "text", text }] };
        }
      } catch {
        // fall through to the generic error
      }
    }

    if (!res.ok) return errorResult(`HTTP ${res.status}: ${text}`);
    return { content: [{ type: "text", text }] };
  };
}
