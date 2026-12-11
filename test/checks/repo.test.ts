import { describe, expect, it } from "vitest";
import { gitignoreCoversEnv, parseGithubUrl, scanPublicRepo } from "../../src/checks/repo.js";
import type { Finding } from "../../src/core/types.js";
import type { Fetcher, FetchOutcome } from "../../src/net/safe-fetch.js";

function res(status: number | null, body = "", headers: Record<string, string> = {}): FetchOutcome {
  return { requestedUrl: "", finalUrl: "", redirects: [], status, headers, setCookies: [], body, truncated: false, tls: null, error: status === null ? { kind: "timeout", message: "응답 시간 초과" } : null, skipped: null };
}

function fakeFetcher(routes: Record<string, FetchOutcome>, limit = 5): Fetcher & { calls: string[] } {
  const calls: string[] = [];
  return {
    limit,
    calls,
    used: () => calls.length,
    remaining: () => limit - calls.length,
    async get(url) {
      calls.push(url);
      if (calls.length > limit) return { ...res(null), skipped: "budget", error: null };
      return routes[url] ?? res(404, "{}");
    },
  };
}

const API = "https://api.github.com/repos/acme/web";
const RAW = "https://raw.githubusercontent.com/acme/web/main";
const meta = res(200, JSON.stringify({ default_branch: "main", private: false }));
const listing = (names: string[]) => res(200, JSON.stringify(names.map((name) => ({ name, type: "file" }))));
const byId = (fs: Finding[]) => Object.fromEntries(fs.map((f) => [f.id, f]));

describe("parseGithubUrl", () => {
  it.each([
    ["https://github.com/acme/web", "acme", "web"],
    ["github.com/acme/web.git", "acme", "web"],
    ["https://github.com/acme/web/", "acme", "web"],
  ])("parses %s", (input, owner, repo) => expect(parseGithubUrl(input)).toEqual({ owner, repo }));

  it.each([
    "https://gitlab.com/acme/web",
    "https://github.com/acme",
    "not a url",
    "https://github.com/../etc",
    "https://github.com/acme/web/tree/main/src",
    "http://github.com/acme/web",
    `https://github.com/acme/web${" ".repeat(2100)}`,
  ])("rejects %s", (input) => {
    expect(() => parseGithubUrl(input)).toThrow(expect.objectContaining({ code: "INVALID_URL" }));
  });
});

describe("gitignoreCoversEnv", () => {
  it.each([
    [".env\n", true],
    [".env*\n", true],
    ["*.env\n", true],
    ["/.env\n", true],
    ["**/.env\n", true],
    [".env.local\n", false],
    ["node_modules\n", false],
    [".env\n!.env\n", false],
    ["config/.env\n", false],
  ])("%j → %s", (gi, expected) => expect(gitignoreCoversEnv(gi)).toBe(expected));
});

describe("scanPublicRepo (R4)", () => {
  it("passes a clean repo and analyses its next.config.js within 5 requests", async () => {
    const f = fakeFetcher({
      [API]: meta,
      [`${API}/contents/?ref=main`]: listing([".gitignore", ".env.example", "next.config.js", "package.json"]),
      [`${RAW}/.gitignore`]: res(200, "node_modules\n.env*\n"),
      [`${RAW}/next.config.js`]: res(200, "module.exports = { poweredByHeader: false }"),
    });
    const { findings, extra } = await scanPublicRepo(f, "https://github.com/acme/web");
    const by = byId(findings);
    expect(by["repo.env_committed"]!.status).toBe("pass");
    expect(by["repo.gitignore_env"]!.status).toBe("pass");
    expect(by["repo.env_example"]!.status).toBe("pass");
    expect(by["header.hsts"]!.title).toBe("next.config.js: HSTS 설정");
    expect(extra).toMatchObject({ defaultBranch: "main", config: { file: "next.config.js", kind: "nextjs" } });
    expect(f.calls.length).toBeLessThanOrEqual(5);
    expect(f.calls.every((u) => u.startsWith("https://api.github.com/") || u.startsWith("https://raw.githubusercontent.com/"))).toBe(true);
  });

  it("fails a committed .env and a .gitignore that does not ignore it", async () => {
    const f = fakeFetcher({
      [API]: meta,
      [`${API}/contents/?ref=main`]: listing([".env", ".env.production", ".env.example", ".gitignore"]),
      [`${RAW}/.gitignore`]: res(200, "node_modules\n"),
    });
    const by = byId((await scanPublicRepo(f, "https://github.com/acme/web")).findings);
    expect([by["repo.env_committed"]!.status, by["repo.env_committed"]!.severity, by["repo.env_committed"]!.value]).toEqual(["fail", "critical", ".env, .env.production"]);
    expect([by["repo.gitignore_env"]!.status, by["repo.gitignore_env"]!.severity]).toEqual(["fail", "high"]);
  });

  it("warns on a missing .gitignore and .env.example", async () => {
    const f = fakeFetcher({ [API]: meta, [`${API}/contents/?ref=main`]: listing(["README.md"]) });
    const by = byId((await scanPublicRepo(f, "https://github.com/acme/web")).findings);
    expect([by["repo.gitignore"]!.status, by["repo.gitignore"]!.severity]).toEqual(["warn", "medium"]);
    expect(by["repo.gitignore_env"]!.status).toBe("fail");
    expect([by["repo.env_example"]!.status, by["repo.env_example"]!.severity]).toEqual(["warn", "low"]);
  });

  it.each([
    [res(404, '{"message":"Not Found"}'), "REPO_NOT_FOUND"],
    [res(403, "{}", { "x-ratelimit-remaining": "0" }), "GITHUB_RATE_LIMITED"],
  ])("maps GitHub errors to codes (R4.3) %#", async (metaRes, code) => {
    await expect(scanPublicRepo(fakeFetcher({ [API]: metaRes }), "https://github.com/acme/web")).rejects.toMatchObject({ code });
  });

  it("marks an unreachable GitHub as unmeasurable", async () => {
    const out = await scanPublicRepo(fakeFetcher({ [API]: res(null) }), "https://github.com/acme/web");
    expect(out.unmeasurable).toBe(true);
    expect(out.findings[0]!.id).toBe("reach.github");
  });

  it("refuses a private repository even when it is readable (token present)", async () => {
    const priv = res(200, JSON.stringify({ default_branch: "main", private: true }));
    await expect(scanPublicRepo(fakeFetcher({ [API]: priv }), "https://github.com/acme/web")).rejects.toMatchObject({ code: "REPO_NOT_FOUND" });
  });

  it.each([
    ["non-JSON 503", res(503, "<html>unavailable</html>")],
    ["JSON object 500", res(500, '{"message":"boom"}')],
  ])("treats a failed root listing as unmeasurable, never as 'no .env' (%s)", async (_label, failedListing) => {
    const out = await scanPublicRepo(fakeFetcher({ [API]: meta, [`${API}/contents/?ref=main`]: failedListing }), "https://github.com/acme/web");
    expect(out.unmeasurable).toBe(true);
    expect(out.findings.some((f) => f.id === "repo.env_committed")).toBe(false);
  });

  it("does not exempt .env.defaults or .env.dist (R4.1)", async () => {
    const f = fakeFetcher({ [API]: meta, [`${API}/contents/?ref=main`]: listing([".env.defaults", ".env.example"]) });
    const by = byId((await scanPublicRepo(f, "https://github.com/acme/web")).findings);
    expect([by["repo.env_committed"]!.status, by["repo.env_committed"]!.value]).toEqual(["fail", ".env.defaults"]);
  });

  it("treats a listing at the 1,000-entry API cap as incomplete", async () => {
    const names = Array.from({ length: 1000 }, (_, i) => `file-${i}.txt`);
    const out = await scanPublicRepo(fakeFetcher({ [API]: meta, [`${API}/contents/?ref=main`]: listing(names) }), "https://github.com/acme/web");
    expect(out.unmeasurable).toBe(true);
  });

  it("rejects a GitHub URL carrying credentials", () => {
    expect(() => parseGithubUrl("https://user:pw@github.com/acme/web")).toThrow(expect.objectContaining({ code: "INVALID_URL" }));
  });
});
