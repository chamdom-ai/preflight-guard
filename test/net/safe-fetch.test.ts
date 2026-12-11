import { gzipSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import { HostRateLimiter } from "../../src/net/rate-limit.js";
import { createFetcher } from "../../src/net/safe-fetch.js";
import { type Fixture, freePort, html, startFixture } from "../helpers/fixture-server.js";

const opts = { maxBytes: 100_000, followRedirects: 3 };
let fx: Fixture | null = null;
afterEach(async () => {
  await fx?.close();
  fx = null;
});

describe("createFetcher", () => {
  it("fetches over pinned HTTPS and records TLS details, headers and cookies", async () => {
    fx = await startFixture({
      "good.test/": (_req, res) =>
        html(res, "<p>hi</p>", { "x-frame-options": "DENY", "set-cookie": ["sid=secret; Secure; HttpOnly", "pref=1"] }),
    });
    const f = createFetcher(fx.options());
    const out = await f.get("https://good.test/", opts);
    expect(out.error).toBeNull();
    expect(out.status).toBe(200);
    expect(out.body).toBe("<p>hi</p>");
    expect(out.headers["x-frame-options"]).toBe("DENY");
    expect(out.setCookies).toHaveLength(2);
    expect(out.tls?.protocol).toMatch(/^TLSv1\.[23]$/);
    expect(out.tls?.daysRemaining).toBeGreaterThan(3000);
    expect(f.used()).toBe(1);
  });

  it("decompresses gzip bodies", async () => {
    fx = await startFixture({
      "good.test/": (_req, res) => {
        res.writeHead(200, { "content-type": "text/html", "content-encoding": "gzip" });
        res.end(gzipSync("<html>zipped</html>"));
      },
    });
    const out = await createFetcher(fx.options()).get("https://good.test/", opts);
    expect(out.body).toBe("<html>zipped</html>");
  });

  it("follows redirects, counting each hop against the budget", async () => {
    fx = await startFixture({
      "redirect.test/": (_req, res) => {
        res.writeHead(301, { location: "https://good.test/final" });
        res.end();
      },
      "good.test/final": (_req, res) => html(res, "done"),
    });
    const f = createFetcher(fx.options());
    const out = await f.get("https://redirect.test/", opts);
    expect(out.finalUrl).toBe("https://good.test/final");
    expect(out.redirects).toEqual(["https://redirect.test/"]);
    expect(out.body).toBe("done");
    expect(f.used()).toBe(2);
  });

  it("returns the redirect itself when following is not allowed", async () => {
    fx = await startFixture({
      "good.test/": (_req, res) => {
        res.writeHead(302, { location: "/elsewhere" });
        res.end();
      },
    });
    const out = await createFetcher(fx.options()).get("https://good.test/", { ...opts, followRedirects: 0 });
    expect(out.status).toBe(302);
    expect(out.headers.location).toBe("/elsewhere");
  });

  it.each(["http://169.254.169.254/latest/meta-data/", "http://localhost/admin", "http://10.0.0.5/"])(
    "refuses a redirect hop to %s without sending it (R7.2)",
    async (target) => {
      fx = await startFixture({
        "good.test/": (_req, res) => {
          res.writeHead(302, { location: target });
          res.end();
        },
      });
      const f = createFetcher(fx.options());
      const out = await f.get("https://good.test/", opts);
      expect(out.error?.kind).toBe("blocked");
      expect(f.used()).toBe(1);
      expect(fx.hits).toEqual(["https://good.test/"]);
    },
  );

  it("times out a silent server (R7.3)", async () => {
    fx = await startFixture({ "good.test/": () => {} });
    const started = Date.now();
    const out = await createFetcher(fx.options({ timeoutMs: 300 })).get("https://good.test/", opts);
    expect(out.error?.kind).toBe("timeout");
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it("caps the body size", async () => {
    fx = await startFixture({ "good.test/": (_req, res) => html(res, "x".repeat(50_000)) });
    const out = await createFetcher(fx.options()).get("https://good.test/", { ...opts, maxBytes: 1000 });
    expect(out.truncated).toBe(true);
    expect(out.body.length).toBe(1000);
  });

  it("stops at the per-call request budget", async () => {
    fx = await startFixture({ "good.test*": (_req, res) => html(res, "ok") });
    const f = createFetcher(fx.options({ limit: 2 }));
    await f.get("https://good.test/a", opts);
    await f.get("https://good.test/b", opts);
    const third = await f.get("https://good.test/c", opts);
    expect(third.skipped).toBe("budget");
    expect(fx.hits).toHaveLength(2);
  });

  it("classifies a refused port", async () => {
    const closed = await freePort();
    fx = await startFixture({}, { portMap: { 443: closed } });
    const out = await createFetcher(fx.options()).get("https://good.test/", opts);
    expect(out.error?.kind).toBe("refused");
  });

  it("classifies an untrusted certificate as tls-cert", async () => {
    fx = await startFixture({ "good.test/": (_req, res) => html(res, "x") });
    const out = await createFetcher(fx.options({ ca: undefined })).get("https://good.test/", opts);
    expect(out.error?.kind).toBe("tls-cert");
  });

  it("classifies an expired certificate as tls-cert", async () => {
    fx = await startFixture({ "expired.test/": (_req, res) => html(res, "x") }, { cert: "expired" });
    const out = await createFetcher(fx.options()).get("https://expired.test/", opts);
    expect(out.error).toEqual({ kind: "tls-cert", message: "인증서 오류: CERT_HAS_EXPIRED" });
  });

  it("classifies plain HTTP on 443 as tls-handshake", async () => {
    fx = await startFixture({ "good.test/": (_req, res) => html(res, "x") });
    const out = await createFetcher(fx.options({ portMap: { 80: fx.httpPort, 443: fx.httpPort } })).get("https://good.test/", opts);
    expect(out.error?.kind).toBe("tls-handshake");
  });

  it("reports DNS failure without spending budget", async () => {
    fx = await startFixture({});
    const f = createFetcher(fx.options());
    const out = await f.get("https://nowhere.example/", opts);
    expect(out.error?.kind).toBe("dns");
    expect(f.used()).toBe(0);
  });

  it("skips a request when the host window is exhausted", async () => {
    fx = await startFixture({ "good.test*": (_req, res) => html(res, "ok") });
    const f = createFetcher(fx.options({ limiter: new HostRateLimiter(60_000, 1) }));
    expect((await f.get("https://good.test/1", opts)).status).toBe(200);
    const second = await f.get("https://good.test/2", opts);
    expect(second.error?.kind).toBe("blocked");
    expect(fx.hits).toHaveLength(1);
  });

  it("bounds a slow DNS lookup by the request timeout and sends nothing after it", async () => {
    fx = await startFixture({ "good.test/": (_req, res) => html(res, "late") });
    // The lookup answers only when released, after the fetcher's own 100 ms timeout has fired.
    const { promise: answer, resolve: release } = Promise.withResolvers<string[]>();
    const started = Date.now();
    const out = await createFetcher(fx.options({ resolve: () => answer, timeoutMs: 100 })).get("https://good.test/", opts);
    expect(out.error?.kind).toBe("timeout");
    expect(Date.now() - started).toBeLessThan(1000);
    release(["127.0.0.1"]);
    await answer;
    await new Promise<void>((r) => setImmediate(r));
    expect(fx.hits).toEqual([]);
  });

  it("drops Authorization on a cross-origin redirect", async () => {
    const seen: Record<string, string | undefined> = {};
    fx = await startFixture({
      "good.test/": (req, res) => {
        seen.first = req.headers.authorization;
        res.writeHead(302, { location: "https://www.good.test/next" });
        res.end();
      },
      "www.good.test/next": (req, res) => {
        seen.second = req.headers.authorization;
        html(res, "ok");
      },
    });
    const out = await createFetcher(fx.options()).get("https://good.test/", { ...opts, headers: { Authorization: "Bearer t0ken" } });
    expect(out.status).toBe(200);
    expect(seen).toEqual({ first: "Bearer t0ken", second: undefined });
  });

  it("reports an undecodable body as an error instead of an empty success", async () => {
    fx = await startFixture({
      "good.test/": (_req, res) => {
        res.writeHead(200, { "content-type": "text/html", "content-encoding": "gzip" });
        res.end("this is not gzip");
      },
    });
    const out = await createFetcher(fx.options()).get("https://good.test/", opts);
    expect([out.status, out.error?.kind, out.body]).toEqual([200, "other", ""]);
  });

  it("reports an unsupported Content-Encoding as an unreadable body", async () => {
    fx = await startFixture({
      "good.test/": (_req, res) => {
        res.writeHead(200, { "content-type": "text/html", "content-encoding": "zstd-custom" });
        res.end("opaque");
      },
    });
    const out = await createFetcher(fx.options()).get("https://good.test/", opts);
    expect([out.status, out.error?.kind, out.body]).toEqual([200, "other", ""]);
  });

  it("does not count a request that never left because DNS timed out", async () => {
    fx = await startFixture({});
    const f = createFetcher(fx.options({ resolve: () => new Promise<string[]>(() => {}), timeoutMs: 50 }));
    expect((await f.get("https://good.test/", opts)).error?.kind).toBe("timeout");
    expect(f.used()).toBe(0);
  });
});
