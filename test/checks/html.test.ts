import { describe, expect, it } from "vitest";
import { decodeEntities, extractLinks, extractScriptSrcs, hasPersonalDataInputs, isKoreanPage, metaContent, visibleText } from "../../src/checks/html.js";

describe("html helpers", () => {
  it("extracts external scripts in order, resolved and de-duplicated", () => {
    const html = `<script src="/a.js"></script><script>inline()</script><script type=module src='https://cdn.example/b.js'></script><script src="/a.js"></script><script src="javascript:x"></script>`;
    expect(extractScriptSrcs(html, "https://site.example/app/")).toEqual(["https://site.example/a.js", "https://cdn.example/b.js"]);
  });

  it("extracts links with text and aria labels", () => {
    const html = `<a href="/privacy"><b>개인정보처리방침</b></a><a href="mailto:x@y.example">mail</a><a aria-label="이용약관" href="/t"><svg></svg></a>`;
    expect(extractLinks(html, "https://s.example/")).toEqual([
      { href: "https://s.example/privacy", text: "개인정보처리방침" },
      { href: "mailto:x@y.example", text: "mail" },
      { href: "https://s.example/t", text: "이용약관" },
    ]);
  });

  it.each([
    ["unclosed anchors", "<a href='/x'>".repeat(100_000)],
    ["stray angle brackets", "<".repeat(1_500_000)],
    ["unclosed comments", "<!--".repeat(300_000)],
    ["unclosed scripts", "<script>".repeat(150_000)],
    ["anchors after the last close", "<a href='/x'>t</a>" + "<a href='/y'>".repeat(100_000)],
  ])("stays linear on hostile HTML: %s", (_label, html) => {
    const started = Date.now();
    extractLinks(html, "https://s.example/");
    visibleText(html);
    extractScriptSrcs(html, "https://s.example/");
    hasPersonalDataInputs(html);
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it("computes visible text without scripts, styles or head", () => {
    expect(visibleText("<head><title>T</title></head><body><script>var a</script><style>.x{}</style><p>Hi &amp; bye</p></body>")).toBe("Hi & bye");
  });

  it("decodes entities safely, leaving invalid code points", () => {
    expect(decodeEntities("&#x1F600; &#39; &#99999999; &bogus;")).toBe("😀 ' &#99999999; &bogus;");
  });

  it("detects Korean pages and personal-data inputs", () => {
    expect(isKoreanPage('<html lang="ko-KR"><body></body></html>')).toBe(true);
    expect(isKoreanPage("<html><body>hello</body></html>")).toBe(false);
    expect(hasPersonalDataInputs('<input type="password">')).toBe(true);
    expect(hasPersonalDataInputs('<input name="user_phone">')).toBe(true);
    expect(hasPersonalDataInputs('<input name="q" data-name="search">')).toBe(false);
  });

  it("reads meta content by http-equiv or name", () => {
    expect(metaContent('<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">', "content-security-policy")).toBe("default-src 'self'");
    expect(metaContent('<meta name="referrer" content="no-referrer">', "referrer")).toBe("no-referrer");
  });

  it("keeps <header> text while dropping <head>", () => {
    const text = visibleText("<html><head><title>T</title></head><body><header>문의 help@a.example</header></body></html>");
    expect(text).toContain("help@a.example");
    expect(text).not.toContain("T ");
  });
});
