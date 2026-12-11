import { describe, expect, it } from "vitest";
import { analyzeConfig, detectConfigKind } from "../../src/checks/config.js";
import type { Finding } from "../../src/core/types.js";

const byId = (fs: Finding[]) => Object.fromEntries(fs.map((f) => [f.id, f]));

const goodNext = `
/** @type {import('next').NextConfig} */
const nextConfig = {
  poweredByHeader: false,
  images: { remotePatterns: [{ protocol: 'https', hostname: 'images.example.com' }] },
  async headers() {
    return [{ source: '/(.*)', headers: [
      { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
      { key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'none'" },
      { key: 'X-Content-Type-Options', value: 'nosniff' },
      { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
      { key: 'Permissions-Policy', value: 'camera=(), microphone=()' },
    ] }];
  },
};
module.exports = nextConfig;`;

const riskyNext = `
const key = "${"sk-" + "proj-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78St90Uv12"}";
export default {
  productionBrowserSourceMaps: true,
  images: { dangerouslyAllowSVG: true, remotePatterns: [{ protocol: 'https', hostname: '**' }] },
  async headers() {
    return [{ source: '/api/:path*', headers: [
      { key: 'Access-Control-Allow-Origin', value: '*' },
      { key: 'Access-Control-Allow-Credentials', value: 'true' },
      { key: 'Content-Security-Policy', value: "script-src 'self' 'unsafe-inline'" },
    ] }];
  },
};`;

const goodNginx = `
server_tokens off;
server { listen 80; server_name app.example; return 301 https://$host$request_uri; }
server {
  listen 443 ssl http2;
  ssl_protocols TLSv1.2 TLSv1.3;
  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
  add_header Content-Security-Policy "default-src 'self'" always;
  add_header X-Frame-Options "DENY" always;
  add_header X-Content-Type-Options "nosniff" always;
  add_header Referrer-Policy "strict-origin-when-cross-origin" always;
  add_header Permissions-Policy "camera=()" always;
  location ~ /\\.(?!well-known) { deny all; }
}`;

const badNginx = `
server {
  listen 80;
  listen 443 ssl;
  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
  autoindex on;
  add_header X-Frame-Options SAMEORIGIN;
  add_header Access-Control-Allow-Origin $http_origin;
  add_header Access-Control-Allow-Credentials true;
}`;

describe("analyzeConfig (R6)", () => {
  it("detects the config kind", () => {
    expect(detectConfigKind(goodNext)).toBe("nextjs");
    expect(detectConfigKind(goodNginx)).toBe("nginx");
    expect(detectConfigKind("hello world")).toBeNull();
  });

  it("passes a hardened next.config.js", () => {
    const { kind, findings } = analyzeConfig(goodNext);
    expect(kind).toBe("nextjs");
    expect(findings.filter((f) => f.status === "fail" || f.status === "warn").map((f) => f.id)).toEqual([]);
  });

  it("flags risky Next.js settings (R6.2) and masks embedded keys", () => {
    const { findings } = analyzeConfig(riskyNext);
    const f = byId(findings);
    expect(f["header.hsts"]!.status).toBe("fail");
    expect([f["header.csp"]!.status, f["header.csp"]!.severity]).toEqual(["warn", "low"]);
    expect([f["header.cors"]!.status, f["header.cors"]!.severity]).toEqual(["fail", "high"]);
    expect(f["config.next.images"]!.status).toBe("warn");
    expect(f["config.next.svg"]!.status).toBe("warn");
    expect(f["header.disclosure"]!.status).toBe("warn");
    expect(f["path.sourcemap"]!.status).toBe("warn");
    expect([f["secret.openai"]!.status, f["secret.openai"]!.severity]).toEqual(["fail", "critical"]);
    expect(JSON.stringify(findings)).not.toContain("Ab12Cd34Ef56");
  });

  it("passes a hardened nginx.conf", () => {
    const { kind, findings } = analyzeConfig(goodNginx);
    expect(kind).toBe("nginx");
    expect(findings.filter((f) => f.status === "fail" || f.status === "warn").map((f) => f.id)).toEqual([]);
  });

  it("flags risky nginx settings (R6.3)", () => {
    const f = byId(analyzeConfig(badNginx).findings);
    expect([f["tls.version"]!.status, f["tls.version"]!.severity]).toEqual(["fail", "high"]);
    expect([f["config.nginx.autoindex"]!.status, f["config.nginx.autoindex"]!.severity]).toEqual(["fail", "medium"]);
    expect(f["https.enforce"]!.status).toBe("warn");
    expect(f["path.dotfiles"]!.status).toBe("warn");
    expect(f["config.nginx.always"]!.status).toBe("warn");
    expect(f["header.disclosure"]!.status).toBe("warn");
    expect([f["header.cors"]!.status, f["header.cors"]!.severity]).toEqual(["fail", "high"]);
    expect(f["header.clickjacking"]!.status).toBe("pass");
  });

  it("honours an explicit kind", () => {
    expect(analyzeConfig("{}", "nextjs").kind).toBe("nextjs");
  });

  it.each([
    ["location floods", "server { " + "location ~ \\.x ".repeat(6_000)],
    ["unterminated add_header", "server { " + 'add_header X "'.repeat(7_000)],
    ["add_header value without semicolon", "server { add_header X-Frame-Options " + " ".repeat(90_000)],
    ["whitespace runs", "server { add_header X-Frame-Options DENY" + " \t".repeat(40_000)],
  ])("stays fast on hostile config: %s", (_label, content) => {
    const started = Date.now();
    analyzeConfig(content.slice(0, 99_000), "nginx");
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it("ignores commented-out directives", () => {
    const nginx = byId(analyzeConfig('server {\n  # add_header X-Frame-Options "DENY" always;\n  listen 443 ssl;\n}', "nginx").findings);
    expect(nginx["header.clickjacking"]!.status).toBe("fail");
    const next = byId(analyzeConfig('module.exports = {\n  // poweredByHeader: false,\n  images: { remotePatterns: [{ hostname: "https://x.example" }] },\n};').findings);
    expect(next["header.disclosure"]!.status).toBe("warn");
  });

  it.each([
    ['module.exports = { images: { remotePatterns: [{ protocol: "https", hostname: "**.example.com" }] } };'],
    ['module.exports = { images: { remotePatterns: [new URL("https://**.example.com/**")] } };'],
  ])("flags a wildcard host in remotePatterns (R6.2) %#", (content) => {
    expect(byId(analyzeConfig(content).findings)["config.next.images"]!.status).toBe("warn");
  });

  it.each([
    ["// nginx 예시: server { listen 80; add_header X-Frame-Options DENY; }\nmodule.exports = { poweredByHeader: false };", "nextjs"],
    ["/* # build notes */\nmodule.exports = {};", "nextjs"],
    ["# module.exports = {}\nserver { listen 443 ssl; }", "nginx"],
    ["# template /*\nserver { listen 443 ssl; }", "nginx"],
  ])("detects the kind from active code, not comments %#", (content, kind) => {
    expect(analyzeConfig(content).kind).toBe(kind);
  });

  it("does not classify a commented-out nginx example alone", () => {
    expect(() => analyzeConfig("// server { listen 443; }")).toThrow(expect.objectContaining({ code: "UNSUPPORTED_CONFIG" }));
  });

  it.each([
    ['module.exports = { images: { remotePatterns: [{ protocol: "https", hostname: "cdn.example", pathname: "/img/**" }] }, env: { CB: "https://*.other.example/x" } };', "pass"],
    ['module.exports = { images: { domains: ["cdn.example"] }, custom: { domains: ["*"] } };', "pass"],
    [`module.exports = { images: { remotePatterns: [{ hostname: "**" }, ${'{ hostname: "a.example", pathname: "/x" }, '.repeat(120)}] } };`, "warn"],
    ['module.exports = { images: { remotePatterns: [{ hostname: "a.example", pathname: "/]" }, { hostname: "*.b.example" }] } };', "warn"],
    ['module.exports = {"images":{remotePatterns:[{hostname:"*.example"}]}};', "warn"],
    ['const note = "images: {}";\nmodule.exports = { images: { remotePatterns: [{ hostname: "**" }] } };', "warn"],
    ['module.exports = {"images":{"remotePatterns":[{"hostname":"**.example.org"}]}};', "warn"],
  ])("judges only images.remotePatterns / images.domains hosts %#", (content, status) => {
    expect(byId(analyzeConfig(content).findings)["config.next.images"]!.status).toBe(status);
  });

  it("reads a long quoted nginx header value", () => {
    const csp = `default-src 'self'; img-src ${"https://cdn.example ".repeat(300)}`;
    const f = byId(analyzeConfig(`server {\n  add_header Content-Security-Policy "${csp}" always;\n}`, "nginx").findings);
    expect(f["header.csp"]!.status).toBe("pass");
  });

  it.each([
    ["random text", undefined, "UNSUPPORTED_CONFIG"],
    ["", undefined, "UNSUPPORTED_CONFIG"],
    ["   ", "nginx", "UNSUPPORTED_CONFIG"],
    ["server {}" + "#".repeat(100_001), undefined, "INPUT_TOO_LARGE"],
  ] as const)("rejects unsupported or oversized input (R6.5) %#", (content, kind, code) => {
    expect(() => analyzeConfig(content, kind)).toThrow(expect.objectContaining({ code }));
  });

  it("is deterministic", () => {
    expect(analyzeConfig(badNginx)).toEqual(analyzeConfig(badNginx));
  });
});
