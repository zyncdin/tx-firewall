import { createApp } from "./app.ts";
import { APP_CONFIG } from "./config.ts";

const app = createApp();

if (import.meta.main) {
  Bun.serve({
    hostname: APP_CONFIG.host,
    port: APP_CONFIG.port,
    fetch: app.fetch,
  });
  console.log(
    `[tx-firewall] listening on http://${APP_CONFIG.host}:${APP_CONFIG.port} (x402=${APP_CONFIG.x402Enabled})`
  );
}

// Direct export for Hono / Cloudflare Workers / Bun compatibility
export default app;
