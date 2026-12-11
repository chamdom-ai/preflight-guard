import { describe, expect, it } from "vitest";
import { evaluateHttpSecurity, isBotChallenge } from "../../src/checks/http-security.js";
import { PROBE_ORIGIN } from "../../src/core/constants.js";
import type { Finding } from "../../src/core/types.js";
import type { FetchOutcome } from "../../src/net/safe-fetch.js";

function outcome(p: Partial<FetchOutcome> = {}): FetchOutcome {
  return {
    requestedUrl: "https://site.example/",
    finalUrl: "https://site.example/",
    redirects: [],
    status: 200,
    headers: {},
    setCookies: [],
    body: "<html></html>",
    truncated: false,
    tls: { protocol: "TLSv1.3", validTo: "2030-01-01T00:00:00.000Z", daysRemaining: 800, authorizationError: null },
    error: null,
    skipped: null,
    ...p,
  };
}
const err = (kind: NonNullable<FetchOutcome["error"]>["kind"], message = kind) => outcome({ status: null, tls: null, error: { kind, message } });
const redirectProbe = outcome({ status: 301, headers: { location: "https://site.example/" }, tls: null });
const strongHeaders = {
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=()",
};
const byId = (fs: Finding[]) => Object.fromEntries(fs.map((f) => [f.id, f]));

describe("evaluateHttpSecurity (§4.1)", () => {
  it("passes a hardened site and keeps the fixed item order", () => {
    const fs = evaluateHttpSecurity(outcome({ headers: strongHeaders, setCookies: ["sid=x; Secure; HttpOnly; SameSite=Lax"] }), redirectProbe, "https");
    expect(fs.map((f) => f.id)).toEqual([
      "tls.version",
      "tls.cert",
      "https.enforce",
      "header.hsts",
      "header.csp",
      "header.clickjacking",
      "header.xcto",
      "header.referrer",
      "header.permissions",
      "header.cors",
      "cookie.secure",
      "cookie.httponly",
      "cookie.samesite",
      "header.disclosure",
    ]);
    expect(fs.filter((f) => f.status === "fail" || f.status === "warn")).toEqual([]);
  });

  it("fails each missing header with the specified severity", () => {
    const f = byId(evaluateHttpSecurity(outcome(), redirectProbe, "https"));
    expect([f["header.hsts"]!.status, f["header.hsts"]!.severity]).toEqual(["fail", "medium"]);
    expect([f["header.csp"]!.status, f["header.csp"]!.severity]).toEqual(["fail", "medium"]);
    expect([f["header.clickjacking"]!.status, f["header.clickjacking"]!.severity]).toEqual(["fail", "medium"]);
    expect([f["header.xcto"]!.status, f["header.xcto"]!.severity]).toEqual(["fail", "low"]);
    expect([f["header.referrer"]!.status, f["header.referrer"]!.severity]).toEqual(["warn", "low"]);
    expect([f["header.permissions"]!.status, f["header.permissions"]!.severity]).toEqual(["warn", "low"]);
    expect(f["cookie.secure"]!.status).toBe("info");
  });

  it("grades partial configurations as warnings", () => {
    const f = byId(
      evaluateHttpSecurity(
        outcome({
          headers: {
            "strict-transport-security": "max-age=600",
            "content-security-policy-report-only": "default-src 'self'",
            "x-frame-options": "ALLOW-FROM https://a.example",
            server: "nginx/1.18.0",
          },
        }),
        redirectProbe,
        "https",
      ),
    );
    expect([f["header.hsts"]!.status, f["header.hsts"]!.severity]).toEqual(["warn", "low"]);
    expect([f["header.csp"]!.status, f["header.csp"]!.severity]).toEqual(["warn", "medium"]);
    expect([f["header.clickjacking"]!.status, f["header.clickjacking"]!.severity]).toEqual(["warn", "low"]);
    expect(f["header.disclosure"]!.status).toBe("warn");
  });

  it("accepts CSP from a meta tag and flags unsafe-inline", () => {
    const body = `<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'self' 'unsafe-inline'"></head></html>`;
    const f = byId(evaluateHttpSecurity(outcome({ body }), redirectProbe, "https"));
    expect([f["header.csp"]!.status, f["header.csp"]!.severity]).toEqual(["warn", "low"]);
  });

  it.each([
    [{ "access-control-allow-origin": "*" }, "warn", "low"],
    [{ "access-control-allow-origin": PROBE_ORIGIN }, "warn", "medium"],
    [{ "access-control-allow-origin": PROBE_ORIGIN, "access-control-allow-credentials": "true" }, "fail", "high"],
    [{ "access-control-allow-origin": "*", "access-control-allow-credentials": "true" }, "fail", "high"],
    [{ "access-control-allow-origin": "https://app.example" }, "pass", "high"],
  ])("judges CORS %o", (headers, status, severity) => {
    const f = byId(evaluateHttpSecurity(outcome({ headers }), redirectProbe, "https"));
    expect([f["header.cors"]!.status, f["header.cors"]!.severity]).toEqual([status, severity]);
  });

  it("reports cookie names only, never values (R1.2)", () => {
    const fs = evaluateHttpSecurity(
      outcome({ setCookies: ["session_id=TOPSECRETVALUE; Path=/", "theme=dark; Secure; SameSite=None"] }),
      redirectProbe,
      "https",
    );
    const f = byId(fs);
    expect(f["cookie.secure"]!.status).toBe("fail");
    expect(f["cookie.httponly"]!.status).toBe("fail");
    expect(f["cookie.httponly"]!.value).toBe("session_id");
    expect(f["cookie.samesite"]!.status).toBe("warn");
    expect(JSON.stringify(fs)).not.toContain("TOPSECRETVALUE");
  });

  it("fails SameSite=None without Secure", () => {
    const f = byId(evaluateHttpSecurity(outcome({ setCookies: ["a=1; SameSite=None"] }), redirectProbe, "https"));
    expect([f["cookie.samesite"]!.status, f["cookie.samesite"]!.severity]).toEqual(["fail", "medium"]);
  });

  it.each([
    [redirectProbe, "pass"],
    [err("refused"), "pass"],
    [err("timeout"), "warn"],
    [outcome({ status: 200, tls: null }), "fail"],
    [outcome({ status: 404, tls: null }), "warn"],
    [outcome({ status: 301, headers: { location: "http://other.example/" }, tls: null }), "warn"],
  ])("judges HTTPS enforcement from the HTTP probe (%#)", (probe, status) => {
    const f = byId(evaluateHttpSecurity(outcome({ headers: strongHeaders }), probe, "https"));
    expect(f["https.enforce"]!.status).toBe(status);
  });

  it("443 refused with HTTP 2xx is HTTPS-not-offered (critical)", () => {
    const f = byId(evaluateHttpSecurity(err("refused"), outcome({ status: 200, tls: null }), "http-fallback"));
    expect([f["https.enforce"]!.status, f["https.enforce"]!.severity]).toEqual(["fail", "critical"]);
    expect(f["header.hsts"]!.status).toBe("info");
  });

  it.each([
    ["tls-cert", "tls.cert", "fail", "critical"],
    ["tls-protocol", "tls.version", "fail", "high"],
    ["tls-handshake", "tls.version", "fail", "high"],
    ["timeout", "tls.version", "warn", "low"],
    ["reset", "tls.cert", "warn", "medium"],
  ] as const)("maps HTTPS error %s to %s %s", (kind, id, status, severity) => {
    const f = byId(evaluateHttpSecurity(err(kind), err("timeout"), "http-fallback"));
    expect([f[id]!.status, f[id]!.severity]).toEqual([status, severity]);
  });

  it("flags a TLS 1.1 negotiation and a certificate about to expire", () => {
    const tls = { protocol: "TLSv1.1", validTo: "2026-12-20T00:00:00.000Z", daysRemaining: 5, authorizationError: null };
    const f = byId(evaluateHttpSecurity(outcome({ tls }), redirectProbe, "https"));
    expect([f["tls.version"]!.status, f["tls.version"]!.severity]).toEqual(["fail", "high"]);
    expect([f["tls.cert"]!.status, f["tls.cert"]!.severity]).toEqual(["warn", "medium"]);
  });

  it("fails TLS when a redirect hop before the final page negotiated TLS 1.1", () => {
    const main = outcome({ legacyTlsHop: { url: "https://old.example/", protocol: "TLSv1.1" } });
    const f = byId(evaluateHttpSecurity(main, redirectProbe, "https"));
    expect([f["tls.version"]!.status, f["tls.version"]!.value]).toEqual(["fail", "TLSv1.1 @ old.example"]);
    expect(f["tls.version"]!.evidence).not.toContain("old.example");
  });

  it("keeps the legacy-hop failure when the final hop is plain HTTP", () => {
    const main = outcome({ tls: null, legacyTlsHop: { url: "https://old.example/", protocol: "TLSv1" } });
    expect(byId(evaluateHttpSecurity(main, redirectProbe, "https"))["tls.version"]!.status).toBe("fail");
  });

  it("keeps the final certificate failure next to a legacy hop", () => {
    const main = outcome({ status: null, tls: null, error: { kind: "tls-cert", message: "인증서 만료" }, legacyTlsHop: { url: "https://old.example/", protocol: "TLSv1.1" } });
    const f = byId(evaluateHttpSecurity(main, redirectProbe, "http-fallback"));
    expect([f["tls.version"]!.status, f["tls.cert"]!.status, f["tls.cert"]!.severity]).toEqual(["fail", "fail", "critical"]);
  });
});

describe("isBotChallenge (R5.5)", () => {
  it.each([
    [{ status: 403, headers: { "cf-mitigated": "challenge" } }, true],
    [{ status: 503, headers: { server: "cloudflare" }, body: "<title>Just a moment...</title>" }, true],
    [{ status: 403, headers: { "x-amzn-waf-action": "captcha" } }, true],
    [{ status: 403, headers: { server: "AkamaiGHost" } }, true],
    [{ status: 403, headers: { server: "nginx" } }, false],
    [{ status: 200, headers: { "cf-mitigated": "challenge" } }, false],
  ])("%o → %s", (p, expected) => expect(isBotChallenge(outcome(p))).toBe(expected));
});
