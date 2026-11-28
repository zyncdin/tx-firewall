import type { MiddlewareHandler } from "hono";

export interface RateLimitOptions {
  /** Max requests allowed per window per client IP */
  limit: number;
  /** Window duration in milliseconds (default 60_000 = 1 min) */
  windowMs?: number;
  /** Optional key prefix to separate free vs paid buckets */
  keyPrefix?: string;
  /**
   * Trust proxy-supplied client-IP headers. Enable ONLY when the server is reachable exclusively through a
   * reverse proxy / CDN you control. Defaults to false, in which case the socket peer address is used.
   */
  trustProxy?: boolean;
  /**
   * Number of trusted reverse-proxy hops in front of the server (default 1). The client IP is read from
   * X-Forwarded-For counting from the RIGHT: each trusted proxy appends the address it saw, so the entry
   * `trustedProxyHops` from the end is the one the outermost trusted proxy observed. Entries further left are
   * supplied by the client and are never trusted.
   */
  trustedProxyHops?: number;
  /**
   * Optional single header set by your edge that carries the real client IP (e.g. "cf-connecting-ip",
   * "fly-client-ip", "x-real-ip"). When set (and trustProxy is true) it takes precedence over X-Forwarded-For.
   * Only use a header your edge overwrites on every request.
   */
  clientIpHeader?: string;
}

interface BucketEntry {
  timestamps: number[];
}

/** Loopback / private / link-local peers almost always mean "a proxy sits in front of us". */
function isPrivateOrLoopback(ip: string): boolean {
  const v = ip.replace(/^::ffff:/i, "");
  if (v === "::1" || v === "localhost" || /^f[cd][0-9a-f]{2}:/i.test(v) || /^fe80:/i.test(v)) return true;
  const m = v.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  return (
    a === 10 ||
    a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

/**
 * Resolves the client IP from proxy headers. Exported for tests.
 * Returns null when the headers do not carry enough hops to be trusted (caller then falls back to the socket peer).
 */
export function resolveForwardedClientIp(
  getHeader: (name: string) => string | undefined,
  trustedProxyHops: number,
  clientIpHeader?: string
): string | null {
  if (clientIpHeader) {
    const v = getHeader(clientIpHeader)?.trim();
    if (v) return v;
  }
  const xff = getHeader("x-forwarded-for");
  if (!xff) return null;
  const parts = xff
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  const hops = Math.max(1, Math.floor(trustedProxyHops));
  if (parts.length < hops) return null;
  return parts[parts.length - hops] ?? null;
}

export function createRateLimiter(opts: RateLimitOptions): MiddlewareHandler {
  const windowMs = opts.windowMs ?? 60_000;
  const limit = opts.limit;
  const prefix = opts.keyPrefix ?? "rl";
  const trustProxy = opts.trustProxy ?? false;
  const trustedProxyHops = opts.trustedProxyHops ?? 1;
  const clientIpHeader = opts.clientIpHeader?.toLowerCase();
  const store = new Map<string, BucketEntry>();
  let warnedSharedBucket = false;

  let lastSweep = Date.now();
  function maybeSweep(now: number) {
    if (now - lastSweep < windowMs) return;
    lastSweep = now;
    const cutoff = now - windowMs;
    for (const [k, v] of store.entries()) {
      const kept = v.timestamps.filter((t) => t > cutoff);
      if (kept.length === 0) store.delete(k);
      else v.timestamps = kept;
    }
  }

  return async (c, next) => {
    const now = Date.now();
    maybeSweep(now);

    const envRemoteIp =
      c.env && typeof c.env === "object" && "remoteIp" in c.env && typeof (c.env as { remoteIp?: unknown }).remoteIp === "string"
        ? (c.env as { remoteIp: string }).remoteIp
        : null;

    let ip: string;
    if (trustProxy) {
      ip =
        resolveForwardedClientIp((name) => c.req.header(name), trustedProxyHops, clientIpHeader) ??
        envRemoteIp ??
        "direct";
    } else {
      ip = envRemoteIp ?? "direct";
      // Misconfiguration guard: behind a reverse proxy every client shares the proxy's address, so one bucket
      // would throttle (or be exhausted by) everybody. Say so once instead of failing silently.
      if (
        !warnedSharedBucket &&
        envRemoteIp &&
        isPrivateOrLoopback(envRemoteIp) &&
        (c.req.header("x-forwarded-for") || c.req.header("cf-connecting-ip") || c.req.header("x-real-ip"))
      ) {
        warnedSharedBucket = true;
        console.warn(
          `[rate-limit] Requests arrive from ${envRemoteIp} with proxy headers but TRUST_PROXY is false: all clients share one rate-limit bucket. ` +
            "If this server sits behind a reverse proxy you control, set TRUST_PROXY=true and TRUSTED_PROXY_HOPS (or CLIENT_IP_HEADER)."
        );
      }
    }

    const key = `${prefix}:${ip}`;
    const cutoff = now - windowMs;
    const entry = store.get(key) ?? { timestamps: [] };
    entry.timestamps = entry.timestamps.filter((t) => t > cutoff);

    const remaining = Math.max(0, limit - entry.timestamps.length - 1);
    const resetEpochSec = Math.ceil(((entry.timestamps[0] ?? now) + windowMs) / 1000);

    c.header("X-RateLimit-Limit", String(limit));
    c.header("X-RateLimit-Remaining", String(remaining));
    c.header("X-RateLimit-Reset", String(resetEpochSec));

    if (entry.timestamps.length >= limit) {
      const retryAfterSec = Math.max(1, Math.ceil(((entry.timestamps[0] ?? now) + windowMs - now) / 1000));
      c.header("Retry-After", String(retryAfterSec));
      return c.json(
        {
          error: "Rate limit exceeded",
          retryAfterSeconds: retryAfterSec,
          limit,
          windowMs,
        },
        429
      );
    }

    entry.timestamps.push(now);
    store.set(key, entry);
    await next();
  };
}
