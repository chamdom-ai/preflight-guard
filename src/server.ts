import { LIMITS } from "./core/constants.js";
import { createHttpServer } from "./mcp/http.js";
import { HostRateLimiter } from "./net/rate-limit.js";

// Be My Agent Builder runs MCP containers on port 8000 by default (8080 is reserved there).
const port = Number(process.env.PORT ?? 8000);
const host = process.env.HOST ?? "0.0.0.0";

const server = createHttpServer({
  limiter: new HostRateLimiter(LIMITS.hostWindowMs, LIMITS.hostWindowMax),
  githubToken: process.env.GITHUB_TOKEN || undefined,
});

server.listen(port, host, () => console.log(JSON.stringify({ ts: new Date().toISOString(), event: "listening", port })));

for (const signal of ["SIGTERM", "SIGINT"] as const) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 10_000).unref();
  });
}
