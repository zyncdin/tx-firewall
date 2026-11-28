import { createApp } from "./app.ts";
import { APP_CONFIG } from "./config.ts";
import { getAttesterInfo } from "./services/binding.ts";
import { getDefaultWatchLeaseManager } from "./services/watchLeases.ts";

const watchManager = getDefaultWatchLeaseManager();
const app = createApp({ watchManager });

if (import.meta.main) {
  const attester = getAttesterInfo();
  watchManager.startPoller(APP_CONFIG.watchPollIntervalMs);

  const server = Bun.serve({
    hostname: APP_CONFIG.host,
    port: APP_CONFIG.port,
    fetch(req, srv) {
      const remoteIp = srv.requestIP(req)?.address ?? "direct";
      return app.fetch(req, { remoteIp });
    },
  });

  const shutdown = () => {
    watchManager.close();
    server.stop(true);
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  console.log(
    `[tx-firewall] listening on http://${APP_CONFIG.host}:${APP_CONFIG.port} (x402=${APP_CONFIG.x402Enabled}, attester=${attester.attesterAddress}${attester.ephemeralDevKey ? " [EPHEMERAL-DEV]" : ""})`
  );
}

// Direct export for Hono / Cloudflare Workers / Bun compatibility
export default app;
