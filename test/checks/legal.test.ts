import { describe, expect, it } from "vitest";
import { evaluateLegal } from "../../src/checks/legal.js";
import type { Finding } from "../../src/core/types.js";

const filler = "<p>" + "우리 서비스는 바이브코딩으로 만든 웹앱을 런칭 전에 점검합니다. ".repeat(8) + "</p>";
const page = (footer: string, extra = "") => `<!doctype html><html lang="ko"><head><title>t</title></head><body>${filler}${extra}<footer>${footer}</footer></body></html>`;
const byId = (fs: Finding[]) => Object.fromEntries(fs.map((f) => [f.id, f]));

describe("evaluateLegal (R3)", () => {
  it("passes a complete Korean footer", () => {
    const html = page(
      `<a href="/privacy">개인정보처리방침</a> <a href="/terms">이용약관</a>
       상호: 앱플로우 | 사업자등록번호: 123-45-67890 | 통신판매업 신고 2026-서울-0001 | <a href="mailto:help@app.example">문의</a>`,
    );
    const { findings, links } = evaluateLegal(html, "https://app.example/");
    expect(findings.every((f) => f.status === "pass")).toBe(true);
    expect(links.privacy).toBe("https://app.example/privacy");
    expect(links.terms).toBe("https://app.example/terms");
  });

  it("fails a missing privacy policy when the page collects personal data (R3.2)", () => {
    const f = byId(evaluateLegal(page("", `<form><input type="email" name="email"></form>`), "https://a.example/").findings);
    expect([f["legal.privacy"]!.status, f["legal.privacy"]!.severity]).toEqual(["fail", "high"]);
  });

  it("only warns when no personal data input exists", () => {
    const f = byId(evaluateLegal(page(""), "https://a.example/").findings);
    expect([f["legal.privacy"]!.status, f["legal.privacy"]!.severity]).toEqual(["warn", "medium"]);
  });

  it("downgrades to low warnings on a client-rendered shell (R3.3)", () => {
    const shell = `<html><head></head><body><div id="root"></div><input type="email"></body></html>`;
    const f = byId(evaluateLegal(shell, "https://a.example/").findings);
    expect([f["legal.privacy"]!.status, f["legal.privacy"]!.severity]).toEqual(["warn", "low"]);
    expect(f["legal.privacy"]!.evidence).toContain("정적 HTML에서 확인 불가");
  });

  it("asks for the statutory name on Korean pages (R3.4)", () => {
    const f = byId(evaluateLegal(page(`<a href="/privacy">개인정보 보호정책</a>`), "https://a.example/").findings);
    expect(f["legal.privacy"]!.status).toBe("pass");
    expect([f["legal.privacy_name"]!.status, f["legal.privacy_name"]!.severity]).toEqual(["warn", "low"]);
  });

  it("does not take the privacy link as the terms link", () => {
    const f = byId(evaluateLegal(page(`<a href="/p">개인정보처리방침</a>`), "https://a.example/").findings);
    expect(f["legal.terms"]!.status).toBe("warn");
  });

  it("accepts a bare registration number as business information (R3.1)", () => {
    const f = byId(evaluateLegal(page("(주)앱플로우 123-45-67890"), "https://a.example/").findings);
    expect(f["legal.business"]!.status).toBe("pass");
  });

  it("stays linear on long address-like runs", () => {
    const started = Date.now();
    evaluateLegal(`<body><p>${"a.".repeat(400_000)}@${"b-".repeat(200_000)}</p></body>`, "https://a.example/");
    expect(Date.now() - started).toBeLessThan(3000);
  });
});
