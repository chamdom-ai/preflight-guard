import { describe, expect, it } from "vitest";
import { findSourceMapUrl, judgePathResponse, judgeSourceMap, secretFindings, sourceMapNotReferenced } from "../../src/checks/exposed-assets.js";
import { findSecrets } from "../../src/checks/secrets.js";
import type { FetchOutcome } from "../../src/net/safe-fetch.js";

function outcome(p: Partial<FetchOutcome> = {}): FetchOutcome {
  return {
    requestedUrl: "https://site.example/x",
    finalUrl: "https://site.example/x",
    redirects: [],
    status: 200,
    headers: { "content-type": "text/plain" },
    setCookies: [],
    body: "",
    truncated: false,
    tls: null,
    error: null,
    skipped: null,
    ...p,
  };
}

describe("judgePathResponse (R2.1)", () => {
  it("fails an exposed .env without echoing values", () => {
    const f = judgePathResponse("/.env", outcome({ body: "DB_PASSWORD=hunter2\nAPI_KEY=abc\n# c\n" }));
    expect([f.id, f.status, f.severity]).toEqual(["path.env", "fail", "critical"]);
    expect(f.evidence).toContain("2개");
    expect(JSON.stringify(f)).not.toContain("hunter2");
  });

  it("does not treat an SPA catch-all page as exposure", () => {
    const spa = outcome({ headers: { "content-type": "text/html" }, body: "<!doctype html><div id=root></div>" });
    expect(judgePathResponse("/.env", spa).status).toBe("pass");
    expect(judgePathResponse("/.git/HEAD", spa).status).toBe("pass");
  });

  it.each(["ref: refs/heads/main\n", "0123456789abcdef0123456789abcdef01234567\n"])("fails an exposed .git/HEAD (%s)", (body) => {
    const f = judgePathResponse("/.git/HEAD", outcome({ body }));
    expect([f.id, f.status, f.severity]).toEqual(["path.git", "fail", "critical"]);
  });

  it("passes 404s and marks robots/sitemap as info", () => {
    expect(judgePathResponse("/.env", outcome({ status: 404, body: "nope" })).status).toBe("pass");
    expect(judgePathResponse("/robots.txt", outcome({ body: "User-agent: *" }))).toMatchObject({ status: "info", evidence: "있음" });
    expect(judgePathResponse("/sitemap.xml", outcome({ status: 404 }))).toMatchObject({ status: "info", evidence: "없음" });
  });

  it("reports unmeasured requests as info", () => {
    expect(judgePathResponse("/.env", outcome({ status: null, error: { kind: "timeout", message: "응답 시간 초과" } })).status).toBe("info");
    expect(judgePathResponse("/.env", outcome({ status: null, skipped: "budget" })).evidence).toContain("한도");
  });
});

describe("source maps (R2.3)", () => {
  it("finds the last sourceMappingURL and resolves it", () => {
    expect(findSourceMapUrl("a();\n//# sourceMappingURL=main.js.map", "https://cdn.example/js/main.js")).toBe("https://cdn.example/js/main.js.map");
    expect(findSourceMapUrl("a();", "https://cdn.example/main.js")).toBeNull();
    expect(findSourceMapUrl("//# sourceMappingURL=data:application/json;base64,eyJ2", "https://x.example/a.js")).toMatch(/^data:/);
  });

  it("warns on a public map and passes a hidden one", () => {
    const pub = judgeSourceMap(outcome({ body: '{"version":3,"sources":["a.ts","b.ts"]}' }), "https://x.example/a.js.map");
    expect([pub.status, pub.severity, pub.evidence]).toEqual(["warn", "medium", "소스맵 공개(원본 파일 2개)"]);
    expect(judgeSourceMap(outcome({ status: 403 }), "https://x.example/a.js.map").status).toBe("pass");
    expect(judgeSourceMap(outcome(), "data:application/json;base64,").status).toBe("warn");
    expect(sourceMapNotReferenced(2).status).toBe("pass");
  });
});

describe("secretFindings (R2.2)", () => {
  it("groups hits per type in pattern order and passes when clean", () => {
    const a = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    const hits = [...findSecrets(`x="${a}"`, "a.js"), ...findSecrets(`AI${"za"}Sy0123456789abcdefghijABCDEFGHIJ_kL`, "b.js")];
    const fs = secretFindings(hits, 2);
    expect(fs.map((f) => [f.id, f.status])).toEqual([
      ["secret.github", "fail"],
      ["secret.google_api_key", "warn"],
    ]);
    expect(secretFindings([], 3)).toMatchObject([{ id: "secret.scan", status: "pass" }]);
  });

  it("does not pass anything when nothing was scanned", () => {
    expect(secretFindings([], 0)).toMatchObject([{ id: "secret.scan", status: "info" }]);
    expect(sourceMapNotReferenced(0)).toMatchObject({ status: "info" });
  });
});

describe("unreadable bodies", () => {
  const broken = outcome({ status: 200, body: "", error: { kind: "other", message: "응답 본문을 끝까지 받지 못함" } });
  it.each(["/.env", "/.git/HEAD"] as const)("a 200 with an unreadable body leaves %s unmeasured", (path) => {
    expect(judgePathResponse(path, broken)).toMatchObject({ status: "info" });
  });
  it("leaves the source map unmeasured", () => {
    expect(judgeSourceMap(broken, "https://site.example/a.js.map")).toMatchObject({ status: "info" });
  });

  it("does not call a cut-off .env or source map private when the prefix is inconclusive", () => {
    const env = outcome({ status: 200, headers: { "content-type": "text/plain" }, body: "# comments only\n# more\n", truncated: true });
    expect(judgePathResponse("/.env", env)).toMatchObject({ status: "info" });
    const map = outcome({ status: 200, headers: { "content-type": "application/json" }, body: '{"version":3,"mappings":"AAAA;', truncated: true });
    expect(judgeSourceMap(map, "https://site.example/a.js.map")).toMatchObject({ status: "info" });
    const lookalike = outcome({ status: 200, headers: { "content-type": "application/json" }, body: '{"title":"sources","pad":"xxx', truncated: true });
    expect(judgeSourceMap(lookalike, "https://site.example/a.js.map")).toMatchObject({ status: "info" });
    const nested = outcome({ status: 200, headers: { "content-type": "application/json" }, body: '{"meta":{"sources":[]},"pad":"xx', truncated: true });
    expect(judgeSourceMap(nested, "https://site.example/a.js.map")).toMatchObject({ status: "info" });
    const real = outcome({ status: 200, headers: { "content-type": "application/json" }, body: '{"version":3,"sources":["a.ts"],"mappings":"AA', truncated: true });
    expect(judgeSourceMap(real, "https://site.example/a.js.map")).toMatchObject({ status: "warn" });
  });
});
