import { CAIP2_BASE, EVM_CHAINS } from "../config.ts";

/**
 * Spending guardrails for the auto-paying stdio MCP client.
 *
 * The client holds a wallet key, so it must never sign whatever a server asks for. A payment challenge is only
 * signed when it asks for Base USDC, with the `exact` scheme, for at most the configured ceiling — and only
 * when the endpoint is HTTPS (plain HTTP is allowed for localhost development only).
 */
export const DEFAULT_MAX_PAYMENT_USDC = "0.05";
const USDC_DECIMALS = 6;

export interface PaymentOption {
  scheme?: string;
  network?: string;
  amount?: string;
  asset?: string;
  payTo?: string;
  [key: string]: unknown;
}

/** Parses a decimal USDC string ("0.05") into atomic units (50000n). Returns null for malformed input. */
export function parseUsdcToAtomic(value: string): bigint | null {
  const v = value.trim().replace(/^\$/, "");
  if (!/^\d+(\.\d{1,6})?$/.test(v)) return null;
  const [whole, frac = ""] = v.split(".");
  return BigInt(whole!) * 10n ** BigInt(USDC_DECIMALS) + BigInt(frac.padEnd(USDC_DECIMALS, "0"));
}

export function resolveMaxPaymentAtomic(envValue: string | undefined): bigint {
  const parsed = parseUsdcToAtomic(envValue && envValue.trim() ? envValue : DEFAULT_MAX_PAYMENT_USDC);
  if (parsed === null) {
    throw new Error(
      `Invalid TX_FIREWALL_MAX_PAYMENT_USDC "${envValue}" (expected a decimal USDC amount such as "0.05")`
    );
  }
  return parsed;
}

/**
 * Keeps only the payment options this client is willing to sign.
 * Returns the acceptable options plus, when none qualify, a human-readable reason for the refusal.
 */
export function filterAcceptablePayments(
  accepts: readonly PaymentOption[] | undefined,
  maxAtomic: bigint
): { acceptable: PaymentOption[]; refusal?: string } {
  const baseUsdc = EVM_CHAINS.base.usdc.toLowerCase();
  const rejected: string[] = [];
  const acceptable: PaymentOption[] = [];

  for (const opt of accepts ?? []) {
    if (opt.scheme !== "exact") {
      rejected.push(`scheme ${String(opt.scheme)} not supported`);
      continue;
    }
    if (opt.network !== CAIP2_BASE) {
      rejected.push(`network ${String(opt.network)} is not Base`);
      continue;
    }
    if (typeof opt.asset !== "string" || opt.asset.toLowerCase() !== baseUsdc) {
      rejected.push(`asset ${String(opt.asset)} is not Base USDC`);
      continue;
    }
    if (typeof opt.amount !== "string" || !/^\d+$/.test(opt.amount)) {
      rejected.push(`amount ${String(opt.amount)} is not an integer`);
      continue;
    }
    const amount = BigInt(opt.amount);
    if (amount > maxAtomic) {
      rejected.push(
        `amount ${formatUsdc(amount)} USDC exceeds the ${formatUsdc(maxAtomic)} USDC ceiling (TX_FIREWALL_MAX_PAYMENT_USDC)`
      );
      continue;
    }
    acceptable.push(opt);
  }

  if (acceptable.length === 0) {
    return {
      acceptable,
      refusal: `Refusing to auto-pay: no acceptable payment option (${rejected.join("; ") || "server offered none"}).`,
    };
  }
  return { acceptable };
}

export function formatUsdc(atomic: bigint): string {
  const whole = atomic / 10n ** BigInt(USDC_DECIMALS);
  const frac = (atomic % 10n ** BigInt(USDC_DECIMALS)).toString().padStart(USDC_DECIMALS, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole.toString();
}

/** A wallet key must only ever be used against HTTPS endpoints (plain HTTP is tolerated for localhost dev). */
export function isSafePaymentEndpoint(baseUrl: string): boolean {
  let u: URL;
  try {
    u = new URL(baseUrl);
  } catch {
    return false;
  }
  if (u.protocol === "https:") return true;
  const host = u.hostname.replace(/^\[|\]$/g, "");
  return u.protocol === "http:" && (host === "localhost" || host === "127.0.0.1" || host === "::1");
}
