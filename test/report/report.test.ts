import { describe, expect, it } from "vitest";
import { DISCLAIMER } from "../../src/core/constants.js";
import { type Finding, ToolError } from "../../src/core/types.js";
import { buildReport } from "../../src/report/build.js";
import { buildFixes } from "../../src/report/fixes.js";
import { gradeOf, pickTop3, score, summarizeAreas } from "../../src/report/grade.js";
import { renderError, renderMarkdown } from "../../src/report/render.js";
import { detectStack } from "../../src/report/stack.js";

function f(id: string, status: Finding["status"], severity: Finding["severity"], area: Finding["area"] = "transport", fixKeys = [id]): Finding {
  return { id, area, title: id, status, severity, value: null, evidence: `${id} evidence`, recommendation: `${id} fix`, fixKeys };
}

describe("score and grade (D-006)", () => {
  it("subtracts full penalties for fails and half (floored) for warnings", () => {
    expect(score([f("a", "fail", "critical"), f("b", "warn", "high"), f("c", "warn", "low"), f("d", "pass", "critical"), f("e", "info", "high")])).toBe(100 - 40 - 7 - 1);
    expect(score([f("a", "fail", "critical"), f("b", "fail", "critical"), f("c", "fail", "critical")])).toBe(0);
  });

  it.each([
    [90, "A"],
    [89, "B"],
    [80, "B"],
    [79, "C"],
    [70, "C"],
    [60, "D"],
    [59, "F"],
  ] as const)("score %i → %s", (points, grade) => expect(gradeOf(points, null)).toBe(grade));

  it("applies the F cap", () => expect(gradeOf(100, "F")).toBe("F"));
});

describe("areas and Top 3", () => {
  it("reports the worst status per area", () => {
    const areas = summarizeAreas([f("a", "pass", "low"), f("b", "warn", "low"), f("c", "info", "low", "legal")], ["transport", "legal", "secrets"]);
    expect(areas.map((a) => [a.id, a.status, a.fail, a.warn])).toEqual([
      ["transport", "warn", 0, 1],
      ["legal", "info", 0, 0],
      ["secrets", "info", 0, 0],
    ]);
  });

  it("orders fail before warn, then severity, then catalogue order", () => {
    const top = pickTop3([f("w-crit", "warn", "critical"), f("f-low", "fail", "low"), f("f-high-1", "fail", "high"), f("f-high-2", "fail", "high")]);
    expect(top.map((t) => t.findingId)).toEqual(["f-high-1", "f-high-2", "f-low"]);
  });
});

describe("detectStack (R5.3)", () => {
  it.each([
    [{ "x-powered-by": "Next.js", "x-vercel-id": "icn1::x" }, "nextjs"],
    [{ "x-nextjs-cache": "HIT" }, "nextjs"],
    [{ "x-vercel-id": "icn1::x", server: "Vercel" }, "vercel"],
    [{ server: "nginx/1.25.3" }, "nginx"],
    [{ server: "cloudflare" }, "cloudflare"],
    [{ "x-powered-by": "Express" }, "express"],
    [{ server: "Apache" }, null],
  ])("%o → %s", (headers, stack) => expect(detectStack(headers as Record<string, string>)).toBe(stack));
});

describe("buildFixes", () => {
  const missing = [f("header.hsts", "fail", "medium"), f("header.xcto", "fail", "low"), f("header.disclosure", "warn", "low"), f("legal.privacy", "fail", "high", "legal")];

  it("merges only the missing headers into one snippet per stack", () => {
    const fixes = buildFixes(missing, ["nextjs", "nginx"]);
    const next = fixes.find((x) => x.stack === "nextjs")!;
    expect(next.code).toContain("Strict-Transport-Security");
    expect(next.code).toContain("X-Content-Type-Options");
    expect(next.code).not.toContain("Content-Security-Policy");
    expect(next.code).toContain("poweredByHeader: false");
    expect(fixes.find((x) => x.stack === "nginx")!.code).toContain('add_header X-Content-Type-Options "nosniff" always;');
    expect(fixes.some((x) => x.key === "header.disclosure")).toBe(false);
    expect(fixes.at(-1)!.key).toBe("legal.footer");
  });

  it("emits valid vercel.json", () => {
    const vercel = buildFixes(missing, ["vercel"]).find((x) => x.stack === "vercel")!;
    expect(JSON.parse(vercel.code).headers[0].headers.map((h: { key: string }) => h.key)).toEqual(["Strict-Transport-Security", "X-Content-Type-Options"]);
  });

  it("returns nothing when nothing needs fixing", () => {
    expect(buildFixes([f("header.hsts", "pass", "medium", "transport", [])], ["nextjs"])).toEqual([]);
  });

  it("changes only what is missing for Express (no unrelated policies)", () => {
    const express = buildFixes([f("header.disclosure", "warn", "low")], ["express"]).find((x) => x.stack === "express")!;
    expect(express.code).toContain('app.disable("x-powered-by")');
    expect(express.code).not.toContain("Strict-Transport-Security");
    expect(express.code).not.toContain("helmet");
  });

  it("amends an existing but weak policy instead of replacing it", () => {
    const weak = { ...f("header.csp", "warn", "low"), value: "default-src 'self' https://cdn.example 'unsafe-inline'" };
    const fixes = buildFixes([weak], ["express", "nginx"]);
    expect(fixes.some((x) => x.code.includes("Content-Security-Policy"))).toBe(false);
    expect(fixes.find((x) => x.key === "header.csp.amend")!.code).toContain("https://cdn.example");
  });
});

describe("secret redaction", () => {
  it("masks a recognized token anywhere in the report and its Markdown", () => {
    const token = "sk-" + "proj-" + "aB3".repeat(20);
    const leaky = { ...f("header.csp", "pass", "medium"), value: `default-src 'self'; report-uri /csp?k=${token}` };
    const r = buildReport({
      tool: "analyze_config",
      target: "config:nextjs",
      findings: [leaky],
      areas: ["transport"],
      verdict: "graded",
      gradeCap: null,
      detected: null,
      requests: { used: 0, limit: 0 },
      startedAt: 0,
      now: 0,
      extra: { note: token },
    });
    for (const s of [JSON.stringify(r), renderMarkdown(r)]) expect(s).not.toContain(token);
    expect(r.findings[0]!.value).toContain("sk-p…");
  });

  it("removes a whole PEM private key block, even unterminated", () => {
    const pem = ["-----BEGIN PRIVATE", " KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE", " KEY-----"].join("");
    const open = ["-----BEGIN RSA PRIVATE", " KEY-----\nMIIEowIBAAKCAQEAzZ"].join("");
    const r = buildReport({
      tool: "analyze_config",
      target: "config:nginx",
      findings: [{ ...f("header.csp", "pass", "medium"), value: `key=${pem};`, evidence: `x ${open}` }],
      areas: ["transport"],
      verdict: "graded",
      gradeCap: null,
      detected: null,
      requests: { used: 0, limit: 0 },
      startedAt: 0,
      now: 0,
    });
    const out = JSON.stringify(r) + renderMarkdown(r);
    expect(out).not.toContain("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC");
    expect(out).not.toContain("MIIEowIBAAKCAQEAzZ");
    expect(r.findings[0]!.value).toBe("key=[PEM 개인키 가림];");
  });
});

describe("buildReport + renderMarkdown", () => {
  const base = {
    tool: "run_preflight" as const,
    target: "https://site.example/",
    areas: ["transport", "exposure", "secrets", "legal"] as const,
    gradeCap: null,
    detected: null,
    requests: { used: 9, limit: 10 },
  };

  it("is deterministic apart from timing and starts with the disclaimer (R5.4, R7.5)", () => {
    const findings = [f("header.csp", "fail", "medium"), f("path.env", "pass", "critical", "exposure")];
    const a = buildReport({ ...base, areas: [...base.areas], findings, verdict: "graded", startedAt: 0, now: 1000 });
    const b = buildReport({ ...base, areas: [...base.areas], findings, verdict: "graded", startedAt: 5000, now: 9000 });
    const strip = ({ measuredAt: _m, durationMs: _d, ...rest }: typeof a) => rest;
    expect(strip(a)).toEqual(strip(b));
    expect(renderMarkdown(a)).toBe(renderMarkdown(b));
    expect(renderMarkdown(a).split("\n")[0]).toBe(`> ⚠️ ${DISCLAIMER}`);
    expect(a.grade).toBe("A");
    expect(a.score).toBe(92);
    expect(a.stack.used).toEqual(["nginx", "nextjs"]);
  });

  it("prefers the requested stack", () => {
    const r = buildReport({ ...base, areas: [...base.areas], findings: [f("header.hsts", "fail", "medium")], verdict: "graded", requested: "cloudflare", startedAt: 0, now: 0 });
    expect(r.stack.used).toEqual(["cloudflare"]);
    expect(r.fixes[0]!.title).toContain("_headers");
  });

  it("omits grade, areas and fixes when unmeasurable (R5.5)", () => {
    const cause = { ...f("reach.main", "warn", "low"), title: "메인 페이지", evidence: "봇 차단(챌린지)" };
    const r = buildReport({ ...base, areas: [...base.areas], findings: [cause], verdict: "unmeasurable", startedAt: 0, now: 0 });
    expect([r.grade, r.score, r.areas, r.fixes, r.top3]).toEqual([null, null, [], [], []]);
    const md = renderMarkdown(r);
    expect(md).toContain("측정 불가");
    expect(md).toContain("`next.config.js`나 `nginx.conf` 내용으로도 점검");
  });

  it("renders errors with the disclaimer first", () => {
    const md = renderError(new ToolError("BLOCKED_TARGET", "사설·내부 주소는 점검하지 않습니다."));
    expect(md.split("\n")[0]).toBe(`> ⚠️ ${DISCLAIMER}`);
    expect(md).toContain("BLOCKED_TARGET");
  });
});
