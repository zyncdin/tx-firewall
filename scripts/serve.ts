import { createApp } from "../src/app.ts";
import { APP_CONFIG } from "../src/config.ts";
import { getAttesterInfo } from "../src/services/binding.ts";
import { getDefaultWatchLeaseManager } from "../src/services/watchLeases.ts";

// Dedicated container/Railway entrypoint with NO `export default` so Bun's auto-serve
// does not attempt a second Bun.serve() on the same PORT (EADDRINUSE).
const watchManager = getDefaultWatchLeaseManager();
const app = createApp({ watchManager });
const attester = getAttesterInfo();

watchManager.startPoller(APP_CONFIG.watchPollIntervalMs);

const server = Bun.serve({
  hostname: APP_CONFIG.host,
  port: APP_CONFIG.port,
  fetch(req, srv) {
    const remoteIp = srv.requestIP(req)?.address ?? "direct";
    // Behind Railway / Cloudflare TLS termination, req.url arrives as http:// while
    // X-Forwarded-Proto is https. Normalize so @x402/hono advertises https:// in resource.url.
    let normalizedReq = req;
    const xfProto = req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
    if (xfProto === "https" && req.url.startsWith("http://")) {
      const httpsUrl = `https://${req.url.slice(7)}`;
      const hasBody = req.method !== "GET" && req.method !== "HEAD";
      normalizedReq = new Request(httpsUrl, {
        method: req.method,
        headers: req.headers,
        ...(hasBody ? { body: req.body } : {}),
      });
    }
    return app.fetch(normalizedReq, { remoteIp });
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
