import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import net from "node:net";
import { fileURLToPath } from "node:url";
import { HostRateLimiter } from "../../src/net/rate-limit.js";
import type { FetcherOptions } from "../../src/net/safe-fetch.js";
import { isBlockedIp } from "../../src/net/target.js";

const TLS_DIR = fileURLToPath(new URL("../fixtures/tls/", import.meta.url));
export const tlsFiles = {
  goodKey: readFileSync(`${TLS_DIR}good.key`),
  goodCert: readFileSync(`${TLS_DIR}good.crt`),
  expiredKey: readFileSync(`${TLS_DIR}expired.key`),
  expiredCert: readFileSync(`${TLS_DIR}expired.crt`),
};

export type Handler = (req: http.IncomingMessage, res: http.ServerResponse) => void;
/** Keys: "<host><path>" (exact), "<host>*" (any path on host) or "*<path>" (any host). */
export type Routes = Record<string, Handler>;

export interface Fixture {
  httpPort: number;
  httpsPort: number;
  /** Request log: "<scheme>://<host><path>" in arrival order. */
  hits: string[];
  close(): Promise<void>;
  options(extra?: Partial<FetcherOptions>): FetcherOptions;
}

function dispatch(routes: Routes, scheme: string, hits: string[]): Handler {
  return (req, res) => {
    const host = (req.headers.host ?? "").replace(/:\d+$/, "");
    const path = req.url ?? "/";
    hits.push(`${scheme}://${host}${path}`);
    const handler = routes[`${host}${path}`] ?? routes[`${host}*`] ?? routes[`*${path}`];
    if (handler) return handler(req, res);
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("not found");
  };
}

async function listen(server: net.Server): Promise<number> {
  const { promise, resolve } = Promise.withResolvers<number>();
  server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
  return promise;
}

export async function freePort(): Promise<number> {
  const server = net.createServer();
  const port = await listen(server);
  const { promise, resolve } = Promise.withResolvers<void>();
  server.close(() => resolve());
  await promise;
  return port;
}

/** Resolves *.test to loopback and allows only loopback through the address policy. */
export const testResolver = async (host: string): Promise<string[]> => {
  if (host.endsWith(".test")) return ["127.0.0.1"];
  throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), { code: "ENOTFOUND" });
};
export const testBlocked = (ip: string): boolean => ip !== "127.0.0.1" && isBlockedIp(ip);

export async function startFixture(
  routes: Routes,
  opts: { cert?: "good" | "expired"; portMap?: Record<number, number> } = {},
): Promise<Fixture> {
  const hits: string[] = [];
  const httpServer = http.createServer(dispatch(routes, "http", hits));
  const expired = opts.cert === "expired";
  const httpsServer = https.createServer(
    { key: expired ? tlsFiles.expiredKey : tlsFiles.goodKey, cert: expired ? tlsFiles.expiredCert : tlsFiles.goodCert },
    dispatch(routes, "https", hits),
  );
  const httpPort = await listen(httpServer);
  const httpsPort = await listen(httpsServer);
  const sockets = new Set<net.Socket>();
  for (const s of [httpServer, httpsServer]) s.on("connection", (c: net.Socket) => sockets.add(c));
  return {
    httpPort,
    httpsPort,
    hits,
    async close() {
      for (const c of sockets) c.destroy();
      await Promise.all(
        [httpServer, httpsServer].map((s) => {
          const { promise, resolve } = Promise.withResolvers<void>();
          s.close(() => resolve());
          return promise;
        }),
      );
    },
    options(extra = {}) {
      return {
        limit: 10,
        timeoutMs: 2000,
        deadline: Date.now() + 30_000,
        limiter: new HostRateLimiter(60_000, 1000),
        resolve: testResolver,
        blocked: testBlocked,
        portMap: { 80: httpPort, 443: httpsPort, ...opts.portMap },
        ca: expired ? tlsFiles.expiredCert : tlsFiles.goodCert,
        ...extra,
      };
    },
  };
}

export function html(res: http.ServerResponse, body: string, headers: Record<string, string | string[]> = {}, status = 200): void {
  res.writeHead(status, { "content-type": "text/html; charset=utf-8", ...headers });
  res.end(body);
}
