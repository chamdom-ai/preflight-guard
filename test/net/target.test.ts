import { describe, expect, it } from "vitest";
import { ToolError } from "../../src/core/types.js";
import { isBlockedHostname, isBlockedIp, normalizeTargetUrl, resolvePublic } from "../../src/net/target.js";

function codeOf(fn: () => unknown): string | null {
  try {
    fn();
    return null;
  } catch (e) {
    return e instanceof ToolError ? e.code : "NOT_TOOL_ERROR";
  }
}

describe("normalizeTargetUrl (R7.1 order)", () => {
  it.each([
    ["example.com", "https://example.com/"],
    ["  https://Example.com/path?q=1#frag ", "https://example.com/path?q=1"],
    ["http://example.com:80/", "http://example.com/"],
    ["https://example.com:443/a", "https://example.com/a"],
    ["example.com/app", "https://example.com/app"],
  ])("accepts %s", (input, expected) => {
    expect(normalizeTargetUrl(input).href).toBe(expected);
  });

  it.each([
    ["", "INVALID_URL"],
    ["https://" + "a".repeat(2050) + ".com", "INVALID_URL"],
    ["https://user:pw@example.com", "INVALID_URL"],
    ["ftp://example.com", "UNSUPPORTED_TARGET"],
    ["javascript:alert(1)", "UNSUPPORTED_TARGET"],
    ["file:///etc/passwd", "UNSUPPORTED_TARGET"],
    // scenario D: private IP wins over the non-standard port
    ["http://127.0.0.1:8080", "BLOCKED_TARGET"],
    ["http://localhost", "BLOCKED_TARGET"],
    ["http://intranet", "BLOCKED_TARGET"],
    ["https://metadata.google.internal/", "BLOCKED_TARGET"],
    ["http://printer.local", "BLOCKED_TARGET"],
    ["http://[::1]/", "BLOCKED_TARGET"],
    ["http://2130706433/", "BLOCKED_TARGET"],
    ["http://0x7f000001/", "BLOCKED_TARGET"],
    ["http://169.254.169.254/latest/meta-data/", "BLOCKED_TARGET"],
    ["http://100.64.1.1/", "BLOCKED_TARGET"],
    ["https://example.com:8443", "UNSUPPORTED_TARGET"],
  ])("rejects %s with %s", (input, code) => {
    expect(codeOf(() => normalizeTargetUrl(input))).toBe(code);
  });
});

describe("isBlockedIp", () => {
  it.each([
    "0.1.2.3",
    "10.0.0.1",
    "100.127.255.255",
    "127.0.0.1",
    "169.254.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.0.0.8",
    "192.0.2.1",
    "192.168.1.1",
    "198.18.0.1",
    "198.51.100.7",
    "203.0.113.9",
    "224.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:10.0.0.1",
    "::ffff:127.0.0.1",
    "64:ff9b::7f00:1",
    "2002:7f00:1::",
    "2001:db8::1",
    "fd00::1",
    "fe80::1",
    "ff02::1",
  ])("blocks %s", (ip) => expect(isBlockedIp(ip)).toBe(true));

  it.each(["8.8.8.8", "93.184.216.34", "172.32.0.1", "100.128.0.1", "::ffff:8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"])(
    "allows %s",
    (ip) => expect(isBlockedIp(ip)).toBe(false),
  );

  it("treats non-IP strings as blocked", () => expect(isBlockedIp("not-an-ip")).toBe(true));
});

describe("isBlockedHostname", () => {
  it.each(["localhost", "a.localhost", "router.lan", "nas.home.arpa", "single", "x.internal."])("blocks %s", (h) =>
    expect(isBlockedHostname(h)).toBe(true),
  );
  it.each(["example.com", "class.chamdom.ai", "localhost.example.com"])("allows %s", (h) => expect(isBlockedHostname(h)).toBe(false));
});

describe("resolvePublic", () => {
  it("rejects when any resolved address is private (DNS rebinding style)", async () => {
    await expect(resolvePublic("evil.example", async () => ["93.184.216.34", "10.0.0.1"])).rejects.toMatchObject({ code: "BLOCKED_TARGET" });
  });
  it("prefers IPv4 among checked addresses", async () => {
    await expect(resolvePublic("ok.example", async () => ["2606:4700:4700::1111", "93.184.216.34"])).resolves.toEqual({
      ok: true,
      ip: "93.184.216.34",
    });
  });
  it("reports DNS failure as a non-error result", async () => {
    await expect(
      resolvePublic("nx.example", async () => {
        throw new Error("ENOTFOUND");
      }),
    ).resolves.toEqual({ ok: false, reason: "dns" });
  });
});
