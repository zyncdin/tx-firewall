import type { MiddlewareHandler } from "hono";

export interface RateLimitOptions {
  /** Max requests allowed per window per client IP */
  limit: number;
  /** Window duration in milliseconds (default 60_000 = 1 min) */
  windowMs?: number;
  /** Optional key prefix to separate free vs paid buckets */
  keyPrefix?: string;
}

interface BucketEntry {
  timestamps: number[];
}

export function createRateLimiter(opts: RateLimitOptions): MiddlewareHandler {
  const windowMs = opts.windowMs ?? 60_000;
  const limit = opts.limit;
  const prefix = opts.keyPrefix ?? "rl";
  const store = new Map<string, BucketEntry>();

  // Periodic sweep to bound memory under high unique-IP churn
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

    const ip =
      c.req.header("cf-connecting-ip") ??
      c.req.header("x-forwarded-for")?.split(",")[0]?.trim() ??
      c.req.header("x-real-ip") ??
      "local";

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
