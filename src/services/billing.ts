import type { CoverageReport } from "../types.ts";

/**
 * x402 settles a payment only when the handler answers with a status below 400.
 * A report whose verdict is UNKNOWN for reasons the caller could not have avoided is therefore returned
 * with a non-2xx status (and the full report in the body) so the caller is not charged for a non-answer:
 *
 *   503 — an upstream dependency (RPC, threat-intel feed, DEX API) was rate-limited or unavailable; retry later.
 *   501 — the service has no check that could ever produce a verdict for this input (a structural coverage gap),
 *         e.g. reputation of an arbitrary Solana wallet, or a non-whitelisted TON Jetton whose custom wallet
 *         bytecode cannot be executed. Retrying will not help.
 */
export interface BillingWaiver {
  status: 501 | 503;
  code: "UPSTREAM_DEGRADED" | "STRUCTURAL_COVERAGE_GAP";
  reason: string;
}

const UPSTREAM_DEGRADED_RE = /429|4029|rate.?limit|timeout|timed out|HTTP 5\d\d|unavailable|socket/i;

export function billingWaiver(report: { verdict: string; coverage?: CoverageReport }): BillingWaiver | null {
  if (report.verdict !== "UNKNOWN" || !report.coverage) return null;
  // Supplemental checks never decide the verdict, so they cannot be the reason a caller is (not) charged
  const skipped = report.coverage.checksSkipped.filter((s) => !s.supplemental);

  const degraded = skipped.find((s) => !s.structural && UPSTREAM_DEGRADED_RE.test(s.reason));
  if (degraded) {
    return {
      status: 503,
      code: "UPSTREAM_DEGRADED",
      reason: `Verdict is UNKNOWN because an upstream dependency was degraded (${degraded.check}); not charged, retry later.`,
    };
  }

  const structural = skipped.find((s) => s.structural === true);
  if (structural) {
    return {
      status: 501,
      code: "STRUCTURAL_COVERAGE_GAP",
      reason: `Verdict is UNKNOWN because no check exists that could verify this input (${structural.check}); not charged, retrying will not change the result.`,
    };
  }

  return null;
}

/** Adds an explicit billing note to a waived report so agents can tell "not charged" from an ordinary error. */
export function withBillingNote<T extends object>(report: T, waiver: BillingWaiver | null): T {
  if (!waiver) return report;
  return { ...report, billing: { charged: false, code: waiver.code, reason: waiver.reason } };
}
